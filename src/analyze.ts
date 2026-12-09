import type { AttachmentInput, EmailInput, Finding, LinkTarget, NotChecked, Report, Severity } from './types';
import { checkArchive } from './checks/archive';
import {
  checkFileType, DANGEROUS_EXT, extensionOf, HTML_EXT, isUninspectedArchive, OFFICE_ZIP_EXT, PLAIN_EXT, sniffType,
} from './checks/filetype';
import { checkHtmlFile } from './checks/html';
import { checkLinks, checkUrl } from './checks/links';
import { checkOffice, listZip } from './checks/office';
import { checkPdf, pdfLinks } from './checks/pdf';
import { checkRtf } from './checks/rtf';
import { checkSender } from './checks/sender';
import { verdict } from './verdict';

export const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const MAX_LISTED_PDF_LINKS = 20;

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, suspicious: 1, info: 2 };

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function isOfficeZip(att: AttachmentInput, bytes: Uint8Array): boolean {
  if (OFFICE_ZIP_EXT.has(extensionOf(att.name))) return true;
  // A renamed Office document still carries its content-types part.
  return listZip(bytes)?.entries.some((e) => e.name === '[Content_Types].xml') ?? false;
}

interface FileResult {
  findings: Finding[];
  notChecked: NotChecked[];
  links: LinkTarget[];
  domains: string[];
}

function checkFile(att: AttachmentInput, bytes: Uint8Array): FileResult {
  const findings = checkFileType(att);
  const notChecked: NotChecked[] = [];
  const links: LinkTarget[] = [];
  const domains: string[] = [];
  const sniffed = sniffType(bytes);
  const ext = extensionOf(att.name);
  let inspected = true;

  if (sniffed === 'ole') {
    findings.push(...checkOffice(att));
  } else if (sniffed === 'pdf') {
    findings.push(...checkPdf(att));
    const inside = pdfLinks(att);
    inside.forEach((href, index) => {
      const result = checkUrl(href, '');
      findings.push(...result.findings);
      if (result.domain) domains.push(result.domain);
      if (index < MAX_LISTED_PDF_LINKS) {
        links.push({ text: `(link inside ${att.name})`, url: result.url, host: result.host, ...(result.via ? { via: result.via } : {}) });
      }
    });
    if (inside.length > MAX_LISTED_PDF_LINKS) {
      links.push({ text: `(and ${inside.length - MAX_LISTED_PDF_LINKS} more links inside ${att.name})`, url: '', host: att.name });
    }
  } else if (sniffed === 'rtf') {
    findings.push(...checkRtf(att));
  } else if (sniffed === 'zip') {
    if (isOfficeZip(att, bytes)) {
      findings.push(...checkOffice(att));
    } else {
      const archive = checkArchive(att);
      findings.push(...archive.findings);
      notChecked.push(...archive.notChecked);
    }
  } else if (sniffed === 'html' || HTML_EXT.has(ext)) {
    findings.push(...checkHtmlFile(att));
  } else if (isUninspectedArchive(att.name, sniffed)) {
    findings.push({
      id: 'archive-uninspected',
      severity: 'suspicious',
      area: 'attachment',
      subject: att.name,
      reason: 'This kind of archive cannot be looked inside, so whatever it contains was not checked.',
    });
  } else {
    inspected = sniffed === 'png' || sniffed === 'jpeg' || sniffed === 'gif' || PLAIN_EXT.has(ext) || DANGEROUS_EXT.has(ext);
  }

  // Never let an unexamined file read as "no problems found".
  if (!inspected && findings.length === 0) {
    notChecked.push({ subject: att.name, reason: 'Mail Check has no checks for this type of file.' });
  }
  // The same problem found many times in one file is one problem.
  const seen = new Set<string>();
  const distinct = findings.filter((f) => {
    const key = `${f.id}|${f.reason}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { findings: distinct, notChecked, links, domains };
}

/** Run every check on one email. Never throws for bad content: failures become "not checked" entries. */
export async function analyze(email: EmailInput): Promise<Report> {
  const findings: Finding[] = [...checkSender(email)];
  const notChecked: NotChecked[] = [];
  const hashes: { name: string; sha256: string }[] = [];

  const links = checkLinks(email);
  findings.push(...links.findings);
  const domains = new Set(links.domains);
  const linkList: LinkTarget[] = [...links.links];

  for (const att of email.attachments) {
    const skip = (reason: string) => notChecked.push({ subject: att.name, reason });

    if (att.kind === 'cloud') {
      if (!att.url) {
        skip('Outlook did not provide the link for this cloud attachment.');
        continue;
      }
      const result = checkUrl(att.url, '');
      if (result.domain) domains.add(result.domain);
      findings.push(...result.findings.map((f) => ({ ...f, subject: att.name })));
      continue;
    }
    if (att.kind === 'item') {
      skip('Attached emails and calendar items are not checked.');
      continue;
    }
    if (att.size > MAX_ATTACHMENT_BYTES || (att.bytes && att.bytes.length > MAX_ATTACHMENT_BYTES)) {
      skip('Larger than 25 MB.');
      continue;
    }
    if (att.error || !att.bytes) {
      skip(att.error ?? 'Outlook could not provide this attachment.');
      continue;
    }

    try {
      const result = checkFile(att, att.bytes);
      findings.push(...result.findings.map((f) => ({ ...f, subject: att.name })));
      notChecked.push(...result.notChecked);
      result.domains.forEach((d) => domains.add(d));
      linkList.push(...result.links);
      hashes.push({ name: att.name, sha256: await sha256Hex(att.bytes) });
    } catch (error) {
      skip(`Check failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  return { verdict: verdict(findings), findings, notChecked, hashes, domains: [...domains], links: linkList };
}
