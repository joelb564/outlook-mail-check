import type { AttachmentInput, EmailInput, Finding, NotChecked, Report, Severity } from './types';
import { checkArchive } from './checks/archive';
import { checkFileType, extensionOf, OFFICE_ZIP_EXT, sniffType } from './checks/filetype';
import { checkLinks, checkUrl } from './checks/links';
import { checkOffice, listZip } from './checks/office';
import { checkPdf } from './checks/pdf';
import { checkSender } from './checks/sender';
import { verdict } from './verdict';

export const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;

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

function checkFile(att: AttachmentInput, bytes: Uint8Array): { findings: Finding[]; notChecked: NotChecked[] } {
  const findings = checkFileType(att);
  const notChecked: NotChecked[] = [];
  const sniffed = sniffType(bytes);
  if (sniffed === 'ole') {
    findings.push(...checkOffice(att));
  } else if (sniffed === 'pdf') {
    findings.push(...checkPdf(att));
  } else if (sniffed === 'zip') {
    if (isOfficeZip(att, bytes)) {
      findings.push(...checkOffice(att));
    } else {
      const archive = checkArchive(att);
      findings.push(...archive.findings);
      notChecked.push(...archive.notChecked);
    }
  }
  return { findings, notChecked };
}

/** Run every check on one email. Never throws for bad content: failures become "not checked" entries. */
export async function analyze(email: EmailInput): Promise<Report> {
  const findings: Finding[] = [...checkSender(email)];
  const notChecked: NotChecked[] = [];
  const hashes: { name: string; sha256: string }[] = [];

  const links = checkLinks(email);
  findings.push(...links.findings);
  const domains = new Set(links.domains);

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
      hashes.push({ name: att.name, sha256: await sha256Hex(att.bytes) });
    } catch (error) {
      skip(`Check failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  return { verdict: verdict(findings), findings, notChecked, hashes, domains: [...domains], links: links.links };
}
