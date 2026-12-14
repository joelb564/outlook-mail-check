import PostalMime from 'postal-mime';
import type { AttachmentInput, EmailInput, Finding, LinkTarget, NotChecked, Report, Severity } from './types';
import { domainShownInText } from './domains';
import { checkArchive } from './checks/archive';
import {
  checkFileType, DANGEROUS_EXT, extensionOf, HTML_EXT, isUninspectedArchive, OFFICE_ZIP_EXT, PLAIN_EXT, sniffType,
  isPlainTextContent,
} from './checks/filetype';
import { checkHtmlFile } from './checks/html';
import { checkLinks, checkUrl, NOT_ATTACHED, scanBody } from './checks/links';
import { checkOffice, listZip, readZipEntry } from './checks/office';
import { checkPdf, pdfLinks } from './checks/pdf';
import { extractPdfImages } from './checks/pdf-images';
import { readAllQr, stitch, type Pixels } from './checks/qr';
import { bodyQrTexts } from './checks/qr-body';
import { carveImages, rtfImages } from './checks/carve';
import { legacyOfficeLinks, officeLinks, rtfLinks, TEXT_LINK_EXT, textFileLinks } from './checks/doc-links';
import { decodeTiff, isTiff } from './checks/tiff';
import { embeddedPictures, pdfVectorPixels, svgPixels } from './checks/vector';
import { checkRtf } from './checks/rtf';
import { checkSender } from './checks/sender';
import { readShortcut } from './checks/shortcut';
import { verdict } from './verdict';

export type { Pixels };
/**
 * Turns image bytes into pixels: one picture, or every frame of an animated
 * one. Supplied by the browser; absent where no decoder exists.
 */
export type DecodeImage = (bytes: Uint8Array) => Promise<Pixels | Pixels[] | null>;
export interface AnalyzeOptions {
  decodeImage?: DecodeImage;
  /** Longest the QR scanning may take for one email, in milliseconds. */
  qrBudgetMs?: number;
}

export const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const MAX_LISTED_PDF_LINKS = 20;
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_EMAIL_DEPTH = 3;
/** How many archives deep Mail Check will look: a zip, a zip inside it, and one more. */
const MAX_ARCHIVE_DEPTH = 3;
/** Files opened inside one archive. */
const MAX_ARCHIVE_FILES_OPENED = 40;
/** Total size of files unpacked from one archive, in memory only. */
const MAX_ARCHIVE_UNPACKED_BYTES = 50 * 1024 * 1024;
const MAX_IMAGES_SCANNED = 40;
const DEFAULT_QR_BUDGET_MS = 10_000;
/** Pictures kept for trying to join split QR codes back together. */
const MAX_GALLERY = 12;
const MAX_GALLERY_PIXELS = 1_000_000;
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
  /** Clock time after which no more pictures are scanned. */
  qrDeadline: number;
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

/** A picture attached to the email in which no QR code was found; it may be one piece of a split code. */
interface GalleryPicture {
  name: string;
  pixels: Pixels;
}

interface QrReport {
  id: 'qr-link' | 'qr-split' | 'qr-hidden';
  /** Attachment name, or undefined for the email body. */
  subject?: string;
  listText: string;
  describe: (host: string) => string;
}

/** Report what a QR code holds: a finding for the code itself, the usual link checks on where it leads, and a list entry. */
function reportQr(text: string, report: QrReport, out: Collected): void {
  const area = report.subject ? ('attachment' as const) : ('links' as const);
  const bare = domainShownInText(text);
  const href = /^https?:\/\//i.test(text) ? text : bare ? `https://${text.trim()}` : null;
  if (!href) {
    if (report.id === 'qr-link') {
      out.findings.push({ id: 'qr-text', severity: 'info', area, subject: report.subject, reason: 'Contains a QR code that holds text rather than a web link.' });
      return;
    }
    out.findings.push({ id: report.id, severity: 'high', area, subject: report.subject, reason: report.describe('text rather than a web link') });
    return;
  }
  const result = checkUrl(href, '');
  out.findings.push({
    id: report.id,
    severity: report.id === 'qr-link' ? 'suspicious' : 'high',
    area,
    subject: report.subject,
    reason: report.describe(result.host),
  });
  out.findings.push(...result.findings.map((f) => (report.subject ? { ...f, area, subject: report.subject } : f)));
  if (result.domain) out.domains.add(result.domain);
  out.links.push(linkTarget(report.listText, result));
}

const ordinaryQr = (name: string): QrReport => ({
  id: 'qr-link',
  subject: name,
  listText: `(QR code in ${name})`,
  describe: (host) => `Contains a QR code that leads to ${host}. Scanning it with a phone skips the protections on your computer.`,
});

/** Count one picture against the email's scanning budget. Returns false once the budget is spent. */
function takeImageSlot(name: string, context: Context, out: Collected): boolean {
  const outOfTime = Date.now() >= context.qrDeadline;
  if (outOfTime || context.imagesScanned >= MAX_IMAGES_SCANNED) {
    if (!context.imageLimitNoted) {
      context.imageLimitNoted = true;
      out.notChecked.push({
        subject: name,
        reason: outOfTime
          ? 'Scanning pictures for QR codes took too long, so not all of them were scanned.'
          : `Only the first ${MAX_IMAGES_SCANNED} pictures were scanned for QR codes.`,
      });
    }
    return false;
  }
  context.imagesScanned++;
  return true;
}

/** Look for QR codes in already-decoded pictures. Returns true if any was found. */
function scanPixels(name: string, pictures: Pixels[], out: Collected): boolean {
  const texts = new Set<string>();
  for (const picture of pictures) {
    try {
      readAllQr(picture).forEach((text) => texts.add(text));
    } catch {
      // A picture that cannot be scanned simply has no readable QR code.
    }
  }
  texts.forEach((text) => reportQr(text, ordinaryQr(name), out));
  return texts.size > 0;
}

function looksLikeSvg(bytes: Uint8Array): boolean {
  if (bytes[0] !== 0x3c && bytes[0] !== 0xef && bytes[0] !== 0x20 && bytes[0] !== 0x0a && bytes[0] !== 0x0d) return false;
  return /<svg[\s>]/i.test(new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 2048)));
}

/** Decode pictures and look for QR codes in them. Pictures with none are offered to `gallery` for the split-code check. */
async function checkQrImages(
  name: string,
  images: Uint8Array[],
  context: Context,
  out: Collected,
  gallery?: GalleryPicture[],
): Promise<void> {
  const decode = context.options.decodeImage;
  for (const image of images) {
    const tiff = isTiff(image);
    const svg = !tiff && looksLikeSvg(image);
    if (!tiff && !svg && !decode) continue;
    if (!takeImageSlot(name, context, out)) return;
    let frames: Pixels[] = [];
    try {
      if (tiff) {
        // Browsers cannot decode TIFF, so it is decoded here.
        const decoded = decodeTiff(image);
        frames = decoded ? [decoded] : [];
      } else if (svg) {
        // An SVG is a drawing written as text. It is read as data and never shown.
        frames = svgPixels(new TextDecoder('utf-8', { fatal: false }).decode(image.subarray(0, MAX_HTML_BYTES)));
      } else if (decode) {
        const decoded = await decode(image);
        frames = decoded ? (Array.isArray(decoded) ? decoded : [decoded]) : [];
      }
    } catch {
      // A picture that will not decode simply has no readable QR code.
    }
    const found = scanPixels(name, frames, out);
    const first = frames[0];
    if (!found && gallery && first && gallery.length < MAX_GALLERY && first.width * first.height <= MAX_GALLERY_PIXELS) {
      gallery.push({ name, pixels: first });
    }
  }
}

/**
 * Try joining neighbouring pictures. A QR code cut in two and shown as two
 * pictures side by side looks whole to a person but not to a scanner.
 */
function checkSplitQr(gallery: GalleryPicture[], out: Collected): void {
  const tryJoin = (names: string[], joined: Pixels): boolean => {
    let texts: string[] = [];
    try {
      texts = readAllQr(joined);
    } catch {
      return false;
    }
    for (const text of texts) {
      reportQr(
        text,
        {
          id: 'qr-split',
          subject: names.join(' + '),
          listText: `(QR code split across ${names.join(' + ')})`,
          describe: (host) => `A QR code has been cut into pieces across these pictures, which is done to hide it from scanners. It leads to ${host}.`,
        },
        out,
      );
    }
    return texts.length > 0;
  };
  const close = (a: number, b: number) => Math.abs(a - b) <= 2;

  for (let i = 0; i + 1 < gallery.length; i++) {
    const [a, b] = [gallery[i], gallery[i + 1]];
    const names = [a.name, b.name];
    if (close(a.pixels.height, b.pixels.height) && (tryJoin(names, stitch(a.pixels, b.pixels, 'across')) || tryJoin(names, stitch(b.pixels, a.pixels, 'across')))) continue;
    if (close(a.pixels.width, b.pixels.width) && (tryJoin(names, stitch(a.pixels, b.pixels, 'down')) || tryJoin(names, stitch(b.pixels, a.pixels, 'down')))) continue;
    // Four quarters in reading order.
    const [c, d] = [gallery[i + 2], gallery[i + 3]];
    if (c && d && [b, c, d].every((p) => close(p.pixels.width, a.pixels.width) && close(p.pixels.height, a.pixels.height))) {
      tryJoin([a.name, b.name, c.name, d.name], stitch(stitch(a.pixels, b.pixels, 'across'), stitch(c.pixels, d.pixels, 'across'), 'down'));
    }
  }
}

/** Check the links found inside a document, and list the first few. */
function listDocumentLinks(name: string, hrefs: string[], out: Collected): void {
  hrefs.forEach((href, index) => {
    const result = checkUrl(href, '');
    for (const f of result.findings) {
      const finding = { ...f, area: 'attachment' as const, subject: name };
      // In an email, a link to a shared file is everyday. A document that
      // sends its reader on to one is a common way to hide what is being sent.
      if (f.id === 'link-file-share') {
        finding.severity = 'suspicious';
        finding.reason = f.reason.replace('The link opens a', 'Has a link to a');
      }
      out.findings.push(finding);
    }
    if (result.domain) out.domains.add(result.domain);
    if (index < MAX_LISTED_PDF_LINKS) out.links.push(linkTarget(`(link inside ${name})`, result));
  });
  if (hrefs.length > MAX_LISTED_PDF_LINKS) {
    out.links.push({ text: `(and ${hrefs.length - MAX_LISTED_PDF_LINKS} more links inside ${name})`, url: '', host: name });
  }
}

/** Look for QR codes drawn out of shapes rather than stored as a picture. */
function scanDrawings(name: string, draw: () => Pixels[], context: Context, out: Collected): void {
  if (Date.now() >= context.qrDeadline) return;
  let drawn: Pixels[] = [];
  try {
    drawn = draw();
  } catch {
    // A drawing that cannot be read simply has no readable QR code.
  }
  scanPixels(name, drawn.filter(() => takeImageSlot(name, context, out)), out);
}

function officeImages(bytes: Uint8Array): Uint8Array[] {
  const entries = listZip(bytes)?.entries ?? [];
  const images: Uint8Array[] = [];
  for (const entry of entries) {
    if (images.length >= MAX_IMAGES_PER_DOCUMENT) break;
    if (!/(^|\/)media\/[^/]+\.(png|jpe?g|gif|bmp|webp|tiff?|svg)$/i.test(entry.name)) continue;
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

/** What a shortcut file would run or open. */
function checkShortcut(name: string, bytes: Uint8Array, out: Collected): void {
  const shortcut = readShortcut(name, bytes);
  if (!shortcut) return;
  const add = (id: string, reason: string) => out.findings.push({ id, severity: 'high', area: 'attachment', subject: name, reason });
  if (shortcut.runs) add('shortcut-target', `This shortcut would run: ${shortcut.runs}`);
  if (shortcut.remoteIcon) {
    add('shortcut-remote-icon', `This shortcut loads its icon from another computer (${shortcut.remoteIcon}), which can give away your Windows sign-in details as soon as its folder is viewed.`);
  }
  if (!shortcut.url) return;
  if (!/^https?:\/\//i.test(shortcut.url)) {
    add('shortcut-target', `This shortcut opens ${shortcut.url}, which is a file or command and not a website.`);
    return;
  }
  const result = checkUrl(shortcut.url, '');
  out.findings.push(...result.findings.map((f) => ({ ...f, area: 'attachment' as const, subject: name })));
  if (result.domain) out.domains.add(result.domain);
  out.links.push(linkTarget(`(shortcut ${name})`, result));
}

/** Findings the archive listing has already reported for a file inside it. */
const REPORTED_BY_LISTING = new Set(['type-dangerous', 'type-double-ext']);

/** Open the files inside a zip, in memory, and check each like an attachment. */
async function checkArchiveContents(
  att: AttachmentInput,
  bytes: Uint8Array,
  depth: number,
  archiveDepth: number,
  context: Context,
  out: Collected,
): Promise<void> {
  const entries = (listZip(bytes)?.entries ?? []).filter((e) => !e.name.endsWith('/') && e.size > 0);
  if (entries.length === 0) return;
  if (archiveDepth + 1 >= MAX_ARCHIVE_DEPTH) {
    out.notChecked.push({ subject: att.name, reason: 'Archives are nested too deeply, so the files inside this one were not checked.' });
    return;
  }
  if (entries.length > MAX_ARCHIVE_FILES_OPENED) {
    out.notChecked.push({ subject: att.name, reason: `Only the first ${MAX_ARCHIVE_FILES_OPENED} files inside were opened and checked.` });
  }
  let unpacked = 0;
  for (const entry of entries.slice(0, MAX_ARCHIVE_FILES_OPENED)) {
    const content = unpacked + entry.size > MAX_ARCHIVE_UNPACKED_BYTES ? null : readZipEntry(bytes, entry.name);
    if (!content) {
      out.notChecked.push({ subject: `${entry.name} (inside ${att.name})`, reason: 'Too large to unpack, or could not be read.' });
      continue;
    }
    unpacked += content.length;
    const inner = emptyCollected();
    const file: AttachmentInput = { name: entry.name, size: content.length, isInline: false, kind: 'file', bytes: content };
    try {
      await checkFile(file, content, depth, archiveDepth + 1, context, inner, []);
    } catch {
      inner.notChecked.push({ subject: entry.name, reason: 'Could not be checked.' });
    }
    const inside = (subject: string | undefined) => `${subject ?? entry.name} (inside ${att.name})`;
    const findings = inner.findings.filter((f) => !(REPORTED_BY_LISTING.has(f.id) && f.subject === entry.name));
    out.findings.push(...findings.map((f) => ({ ...f, area: 'attachment' as const, subject: inside(f.subject) })));
    out.notChecked.push(...inner.notChecked.map((n) => ({ ...n, subject: inside(n.subject) })));
    // Only files with something to report get their own entry; a zip of fifty ordinary files stays one line.
    const reported = new Set(findings.map((f) => f.subject));
    out.hashes.push(...inner.hashes.filter((h) => reported.has(h.name)).map((h) => ({ ...h, name: inside(h.name) })));
    out.links.push(...inner.links.map((l) => ({ ...l, text: `${l.text || '(image or button)'} (inside ${att.name})` })));
    inner.domains.forEach((d) => out.domains.add(d));
  }
}

const CALENDAR_START = /^\s*BEGIN:VCALENDAR/i;
const INTERNET_SHORTCUT_EXT = new Set(['url', 'website']);

/** Wording that hands over the password for a locked file. */
const PASSWORD_WORDING = /\b(pass\s?word|pass\s?code|pass\s?phrase|pwd)\b|\b(pass|pin)\b\s*(code\s*)?(is\b|[:=\-\u2013]|\d)/i;
const LOCKED_FILE_IDS = new Set(['archive-encrypted', 'office-encrypted']);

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

async function checkFile(
  att: AttachmentInput,
  bytes: Uint8Array,
  depth: number,
  archiveDepth: number,
  context: Context,
  out: Collected,
  gallery: GalleryPicture[],
): Promise<void> {
  const findings = checkFileType(att);
  const local = emptyCollected();
  const sniffed = sniffType(bytes);
  const ext = extensionOf(att.name);
  let inspected = true;

  if (ext === 'eml') {
    await checkAttachedEmail(att.name, bytes, depth, context, local);
  } else if (sniffed === 'lnk' || INTERNET_SHORTCUT_EXT.has(ext)) {
    checkShortcut(att.name, bytes, local);
  } else if (sniffed === 'unknown' && CALENDAR_START.test(new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 64)))) {
    checkInvitation(att.name, new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, MAX_HTML_BYTES)), local);
  } else if (sniffed === 'ole' && ext === 'msg') {
    local.notChecked.push({ subject: att.name, reason: 'Saved Outlook messages (.msg) cannot be looked inside.' });
  } else if (sniffed === 'ole') {
    findings.push(...checkOffice(att));
    listDocumentLinks(att.name, legacyOfficeLinks(bytes), local);
    await checkQrImages(att.name, carveImages(bytes, MAX_IMAGES_PER_DOCUMENT), context, local);
  } else if (sniffed === 'pdf') {
    findings.push(...checkPdf(att));
    listDocumentLinks(att.name, pdfLinks(att), local);
    const pictures = extractPdfImages(bytes);
    scanPixels(att.name, pictures.rasters.filter(() => takeImageSlot(att.name, context, local)), local);
    await checkQrImages(att.name, pictures.jpegs, context, local);
    scanDrawings(att.name, () => pdfVectorPixels(bytes), context, local);
  } else if (sniffed === 'rtf') {
    findings.push(...checkRtf(att));
    listDocumentLinks(att.name, rtfLinks(bytes), local);
    await checkQrImages(att.name, rtfImages(bytes, MAX_IMAGES_PER_DOCUMENT), context, local);
  } else if (sniffed === 'zip') {
    if (isOfficeZip(att, bytes)) {
      findings.push(...checkOffice(att));
      listDocumentLinks(att.name, officeLinks(bytes), local);
      await checkQrImages(att.name, officeImages(bytes), context, local);
    } else {
      const archive = checkArchive(att);
      findings.push(...archive.findings);
      local.notChecked.push(...archive.notChecked);
      if (!listZip(bytes)?.encrypted) await checkArchiveContents(att, bytes, depth, archiveDepth, context, local);
    }
  } else if (sniffed === 'html' || HTML_EXT.has(ext)) {
    findings.push(...checkHtmlFile(att));
    // The page's own links, read the same way as the email body: parsed as data, never displayed.
    const page = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, MAX_HTML_BYTES));
    const inside = checkLinks({ bodyHtml: page, attachments: [], from: { name: '', address: '' }, replyTo: [], subject: '', headers: null });
    findings.push(...inside.findings.map((f) => ({ ...f, area: 'attachment' as const })));
    inside.domains.forEach((d) => local.domains.add(d));
    local.links.push(...inside.links.slice(0, MAX_LISTED_PDF_LINKS).map((l) => ({ ...l, text: `${l.text || '(image or button)'} (inside ${att.name})` })));
    // A QR code drawn out of shapes, or a picture stored in the page as text.
    scanDrawings(att.name, () => svgPixels(page), context, local);
    await checkQrImages(att.name, embeddedPictures(page, MAX_IMAGES_PER_DOCUMENT), context, local);
  } else if (isUninspectedArchive(att.name, sniffed)) {
    findings.push({
      id: 'archive-uninspected',
      severity: 'suspicious',
      area: 'attachment',
      subject: att.name,
      reason: 'This kind of archive cannot be looked inside, so whatever it contains was not checked.',
    });
  } else if (sniffed === 'png' || sniffed === 'jpeg' || sniffed === 'gif' || sniffed === 'bmp' || sniffed === 'webp' || sniffed === 'tiff') {
    await checkQrImages(att.name, [bytes], context, local, gallery);
  } else {
    const plainText = ext === '' && sniffed === 'unknown' && isPlainTextContent(bytes);
    inspected = PLAIN_EXT.has(ext) || DANGEROUS_EXT.has(ext) || plainText;
    // Nothing runs when a text file is opened, but it can still tell its reader to follow a link.
    if (plainText || TEXT_LINK_EXT.has(ext)) listDocumentLinks(att.name, textFileLinks(bytes, ext === 'csv'), local);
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
  out.notChecked.push(...links.notChecked);

  for (const text of bodyQrTexts(email.bodyHtml)) {
    reportQr(
      text,
      {
        id: 'qr-hidden',
        listText: '(QR code drawn in the email)',
        describe: (host) => `The email draws a QR code out of text or table cells instead of a picture, which is done to hide it from scanners. It leads to ${host}.`,
      },
      out,
    );
  }

  const gallery: GalleryPicture[] = [];
  const findingsBefore = out.findings.length;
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
      skip(NOT_ATTACHED(result.domain ?? result.host));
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
      await checkFile(att, att.bytes, depth, 0, context, out, gallery);
    } catch (error) {
      skip(`Check failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  checkSplitQr(gallery, out);

  const locked = out.findings.slice(findingsBefore).filter((f) => LOCKED_FILE_IDS.has(f.id));
  if (locked.length && PASSWORD_WORDING.test(scanBody(email.bodyHtml).text)) {
    for (const subject of new Set(locked.map((f) => f.subject))) {
      out.findings.push({
        id: 'password-in-email',
        severity: 'high',
        area: 'attachment',
        subject,
        reason: 'The email gives the password for this locked file. Locking a file and sending the password with it is a way to get malware past scanners.',
      });
    }
  }
}

/** Run every check on one email. Never throws for bad content: failures become "not checked" entries. */
export async function analyze(email: EmailInput, options: AnalyzeOptions = {}): Promise<Report> {
  const out = emptyCollected();
  out.findings.push(...checkSender(email));
  await checkContents(email, 0, { options, imagesScanned: 0, imageLimitNoted: false, qrDeadline: Date.now() + (options.qrBudgetMs ?? DEFAULT_QR_BUDGET_MS) }, out);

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
