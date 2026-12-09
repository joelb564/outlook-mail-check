import PostalMime from 'postal-mime';
import type { AttachmentInput, EmailInput, Finding, LinkTarget, NotChecked, Report, Severity } from './types';
import { domainShownInText } from './domains';
import { checkArchive } from './checks/archive';
import {
  checkFileType, DANGEROUS_EXT, extensionOf, HTML_EXT, isUninspectedArchive, OFFICE_ZIP_EXT, PLAIN_EXT, sniffType,
} from './checks/filetype';
import { checkHtmlFile } from './checks/html';
import { checkLinks, checkUrl } from './checks/links';
import { checkOffice, listZip, readZipEntry } from './checks/office';
import { checkPdf, pdfLinks } from './checks/pdf';
import { readQr, type Pixels } from './checks/qr';
import { checkRtf } from './checks/rtf';
import { checkSender } from './checks/sender';
import { verdict } from './verdict';

export type { Pixels };
/** Turns image bytes into pixels. Supplied by the browser; absent where no decoder exists. */
export type ImageDecoder = (bytes: Uint8Array) => Promise<Pixels | null>;
export interface AnalyzeOptions {
  decodeImage?: ImageDecoder;
}

export const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const MAX_LISTED_PDF_LINKS = 20;
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_EMAIL_DEPTH = 3;
const MAX_IMAGES_SCANNED = 20;
const MAX_IMAGES_PER_DOCUMENT = 20;

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, suspicious: 1, info: 2 };

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Everything found so far, gathered across the email, its attachments and anything nested in them. */
interface Collected {
  findings: Finding[];
  notChecked: NotChecked[];
  hashes: { name: string; sha256: string }[];
  links: LinkTarget[];
  domains: Set<string>;
}

interface Context {
  options: AnalyzeOptions;
  /** Pictures scanned for QR codes so far, across the whole email. */
  imagesScanned: number;
  imageLimitNoted: boolean;
}

const emptyCollected = (): Collected => ({ findings: [], notChecked: [], hashes: [], links: [], domains: new Set() });
const linkTarget = (text: string, result: { url: string; host: string; via: string | null }): LinkTarget => ({
  text,
  url: result.url,
  host: result.host,
  ...(result.via ? { via: result.via } : {}),
});

function isOfficeZip(att: AttachmentInput, bytes: Uint8Array): boolean {
  if (OFFICE_ZIP_EXT.has(extensionOf(att.name))) return true;
  // A renamed Office document still carries its content-types part.
  return listZip(bytes)?.entries.some((e) => e.name === '[Content_Types].xml') ?? false;
}

/** Look for QR codes in pictures and treat what they hold as links. */
async function checkQrImages(name: string, images: Uint8Array[], context: Context, out: Collected): Promise<void> {
  const decode = context.options.decodeImage;
  if (!decode) return;
  for (const image of images) {
    if (context.imagesScanned >= MAX_IMAGES_SCANNED) {
      if (!context.imageLimitNoted) {
        context.imageLimitNoted = true;
        out.notChecked.push({ subject: name, reason: `Only the first ${MAX_IMAGES_SCANNED} pictures were scanned for QR codes.` });
      }
      return;
    }
    context.imagesScanned++;
    let text: string | null = null;
    try {
      const pixels = await decode(image);
      text = pixels ? readQr(pixels) : null;
    } catch {
      // A picture that will not decode simply has no readable QR code.
    }
    if (!text) continue;

    const bare = domainShownInText(text);
    const href = /^https?:\/\//i.test(text) ? text : bare ? `https://${text.trim()}` : null;
    if (!href) {
      out.findings.push({ id: 'qr-text', severity: 'info', area: 'attachment', subject: name, reason: 'Contains a QR code that holds text rather than a web link.' });
      continue;
    }
    const result = checkUrl(href, '');
    out.findings.push({
      id: 'qr-link',
      severity: 'suspicious',
      area: 'attachment',
      subject: name,
      reason: `Contains a QR code that leads to ${result.host}. Scanning it with a phone skips the protections on your computer.`,
    });
    out.findings.push(...result.findings.map((f) => ({ ...f, area: 'attachment' as const, subject: name })));
    if (result.domain) out.domains.add(result.domain);
    out.links.push(linkTarget(`(QR code in ${name})`, result));
  }
}

function officeImages(bytes: Uint8Array): Uint8Array[] {
  const entries = listZip(bytes)?.entries ?? [];
  const images: Uint8Array[] = [];
  for (const entry of entries) {
    if (images.length >= MAX_IMAGES_PER_DOCUMENT) break;
    if (!/(^|\/)media\/[^/]+\.(png|jpe?g|gif)$/i.test(entry.name)) continue;
    const content = readZipEntry(bytes, entry.name);
    if (content) images.push(content);
  }
  return images;
}

/** Links in a calendar invitation. */
function checkInvitation(name: string, text: string, out: Collected): void {
  const unfolded = text.replace(/\r?\n[ \t]/g, '');
  const seen = new Set<string>();
  for (const match of unfolded.matchAll(/https?:\/\/[^\s<>"'\\]+/gi)) {
    const href = match[0].replace(/[.,;:!?)]+$/, '');
    if (seen.has(href)) continue;
    seen.add(href);
    const result = checkUrl(href, '');
    out.findings.push(...result.findings.map((f) => ({ ...f, area: 'attachment' as const, subject: name })));
    if (result.domain) out.domains.add(result.domain);
    out.links.push(linkTarget(`(in invitation ${name})`, result));
  }
}

const escapeHtml = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** Open an attached email as data and check its links and attachments as if it were the email itself. */
async function checkAttachedEmail(
  name: string,
  raw: string | Uint8Array,
  depth: number,
  context: Context,
  out: Collected,
): Promise<void> {
  if (depth >= MAX_EMAIL_DEPTH) {
    out.notChecked.push({ subject: name, reason: 'Attached emails are nested too deeply to check.' });
    return;
  }
  const parsed = await PostalMime.parse(raw, { forceRfc822Attachments: true });
  const attachments: AttachmentInput[] = parsed.attachments.map((a, index) => {
    const content = a.content as ArrayBuffer | Uint8Array | string;
    const bytes =
      typeof content === 'string' ? new TextEncoder().encode(content) : content instanceof Uint8Array ? content : new Uint8Array(content);
    const fallback = a.mimeType === 'message/rfc822' ? `attached-message-${index + 1}.eml` : `unnamed-attachment-${index + 1}`;
    return { name: a.filename || fallback, size: bytes.length, isInline: a.disposition === 'inline' || !!a.related, kind: 'file', bytes };
  });
  const bodyHtml = parsed.html ?? (parsed.text ? `<pre>${escapeHtml(parsed.text)}</pre>` : '');

  const inner = emptyCollected();
  await checkContents({ bodyHtml, attachments }, depth + 1, context, inner);

  // Say where each nested result came from.
  out.findings.push(
    ...inner.findings.map((f) => (f.area === 'attachment' ? { ...f, subject: `${f.subject ?? 'attachment'} (inside ${name})` } : f)),
  );
  out.notChecked.push(...inner.notChecked.map((n) => ({ ...n, subject: `${n.subject} (inside ${name})` })));
  out.hashes.push(...inner.hashes.map((h) => ({ ...h, name: `${h.name} (inside ${name})` })));
  out.links.push(...inner.links.map((l) => ({ ...l, text: `${l.text || '(image or button)'} (in attached email ${name})` })));
  inner.domains.forEach((d) => out.domains.add(d));
}

async function checkFile(att: AttachmentInput, bytes: Uint8Array, depth: number, context: Context, out: Collected): Promise<void> {
  const findings = checkFileType(att);
  const local = emptyCollected();
  const sniffed = sniffType(bytes);
  const ext = extensionOf(att.name);
  let inspected = true;

  if (ext === 'eml') {
    await checkAttachedEmail(att.name, bytes, depth, context, local);
  } else if (sniffed === 'ole' && ext === 'msg') {
    local.notChecked.push({ subject: att.name, reason: 'Saved Outlook messages (.msg) cannot be looked inside.' });
  } else if (sniffed === 'ole') {
    findings.push(...checkOffice(att));
  } else if (sniffed === 'pdf') {
    findings.push(...checkPdf(att));
    const inside = pdfLinks(att);
    inside.forEach((href, index) => {
      const result = checkUrl(href, '');
      findings.push(...result.findings);
      if (result.domain) local.domains.add(result.domain);
      if (index < MAX_LISTED_PDF_LINKS) local.links.push(linkTarget(`(link inside ${att.name})`, result));
    });
    if (inside.length > MAX_LISTED_PDF_LINKS) {
      local.links.push({ text: `(and ${inside.length - MAX_LISTED_PDF_LINKS} more links inside ${att.name})`, url: '', host: att.name });
    }
  } else if (sniffed === 'rtf') {
    findings.push(...checkRtf(att));
  } else if (sniffed === 'zip') {
    if (isOfficeZip(att, bytes)) {
      findings.push(...checkOffice(att));
      await checkQrImages(att.name, officeImages(bytes), context, local);
    } else {
      const archive = checkArchive(att);
      findings.push(...archive.findings);
      local.notChecked.push(...archive.notChecked);
    }
  } else if (sniffed === 'html' || HTML_EXT.has(ext)) {
    findings.push(...checkHtmlFile(att));
    // The page's own links, read the same way as the email body: parsed as data, never displayed.
    const page = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, MAX_HTML_BYTES));
    const inside = checkLinks({ bodyHtml: page, attachments: [], from: { name: '', address: '' }, replyTo: [], subject: '', headers: null });
    findings.push(...inside.findings.map((f) => ({ ...f, area: 'attachment' as const })));
    inside.domains.forEach((d) => local.domains.add(d));
    local.links.push(...inside.links.slice(0, MAX_LISTED_PDF_LINKS).map((l) => ({ ...l, text: `${l.text || '(image or button)'} (inside ${att.name})` })));
  } else if (isUninspectedArchive(att.name, sniffed)) {
    findings.push({
      id: 'archive-uninspected',
      severity: 'suspicious',
      area: 'attachment',
      subject: att.name,
      reason: 'This kind of archive cannot be looked inside, so whatever it contains was not checked.',
    });
  } else if (sniffed === 'png' || sniffed === 'jpeg' || sniffed === 'gif') {
    await checkQrImages(att.name, [bytes], context, local);
  } else {
    inspected = PLAIN_EXT.has(ext) || DANGEROUS_EXT.has(ext);
  }

  // Never let an unexamined file read as "no problems found".
  if (!inspected && findings.length === 0) {
    local.notChecked.push({ subject: att.name, reason: 'Mail Check has no checks for this type of file.' });
  }

  // The same problem found many times in one file is one problem.
  const seen = new Set<string>();
  const own = [...findings.map((f) => ({ ...f, subject: att.name })), ...local.findings].filter((f) => {
    const key = `${f.id}|${f.subject}|${f.reason}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  out.findings.push(...own);
  out.notChecked.push(...local.notChecked);
  out.hashes.push({ name: att.name, sha256: await sha256Hex(bytes) }, ...local.hashes);
  out.links.push(...local.links);
  local.domains.forEach((d) => out.domains.add(d));
}

/** Check the links in a body and every attachment. Used for the email itself and for emails attached to it. */
async function checkContents(
  email: Pick<EmailInput, 'bodyHtml' | 'attachments'>,
  depth: number,
  context: Context,
  out: Collected,
): Promise<void> {
  const links = checkLinks({ ...email, from: { name: '', address: '' }, replyTo: [], subject: '', headers: null });
  out.findings.push(...links.findings);
  out.links.push(...links.links);
  links.domains.forEach((d) => out.domains.add(d));

  for (const att of email.attachments) {
    const skip = (reason: string) => out.notChecked.push({ subject: att.name, reason });

    if (att.kind === 'cloud') {
      if (!att.url) {
        skip('Outlook did not provide the link for this cloud attachment.');
        continue;
      }
      const result = checkUrl(att.url, '');
      if (result.domain) out.domains.add(result.domain);
      out.findings.push(...result.findings.map((f) => ({ ...f, subject: att.name })));
      continue;
    }
    if (att.size > MAX_ATTACHMENT_BYTES || (att.bytes && att.bytes.length > MAX_ATTACHMENT_BYTES)) {
      skip('Larger than 25 MB.');
      continue;
    }
    try {
      if (att.kind === 'item') {
        if (!att.text) skip('Attached emails and calendar items are not checked.');
        else if (att.itemFormat === 'ics') checkInvitation(att.name, att.text, out);
        else await checkAttachedEmail(att.name, att.text, depth, context, out);
        continue;
      }
      if (att.error || !att.bytes) {
        skip(att.error ?? 'Outlook could not provide this attachment.');
        continue;
      }
      await checkFile(att, att.bytes, depth, context, out);
    } catch (error) {
      skip(`Check failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}

/** Run every check on one email. Never throws for bad content: failures become "not checked" entries. */
export async function analyze(email: EmailInput, options: AnalyzeOptions = {}): Promise<Report> {
  const out = emptyCollected();
  out.findings.push(...checkSender(email));
  await checkContents(email, 0, { options, imagesScanned: 0, imageLimitNoted: false }, out);

  out.findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  return {
    verdict: verdict(out.findings),
    findings: out.findings,
    notChecked: out.notChecked,
    hashes: out.hashes,
    domains: [...out.domains],
    links: out.links,
  };
}
