import type { AttachmentInput, Finding } from '../types';

export type Sniffed =
  | 'exe' | 'zip' | 'ole' | 'pdf' | 'rtf' | 'png' | 'jpeg' | 'gif' | 'iso' | 'lnk' | 'html' | 'unknown';

export const DANGEROUS_EXT = new Set([
  'exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'ps1', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta',
  'lnk', 'iso', 'img', 'vhd', 'vhdx', 'msi', 'jar', 'one', 'chm', 'cpl', 'dll', 'reg',
]);

const HTML_EXT = new Set(['html', 'htm', 'shtml', 'svg']);
export const OFFICE_ZIP_EXT = new Set(['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'ppsx', 'ppsm']);

const EXPECTED: Record<string, Sniffed> = {
  pdf: 'pdf',
  docx: 'zip', xlsx: 'zip', pptx: 'zip', docm: 'zip', xlsm: 'zip', pptm: 'zip',
  doc: 'ole', xls: 'ole', ppt: 'ole', msg: 'ole',
  png: 'png', jpg: 'jpeg', jpeg: 'jpeg', gif: 'gif', zip: 'zip',
};

const DESCRIPTION: Record<Sniffed, string> = {
  exe: 'a Windows program', zip: 'a zip archive', ole: 'an older Office document', pdf: 'a PDF',
  rtf: 'a rich-text document', png: 'a PNG image', jpeg: 'a JPEG image', gif: 'a GIF image',
  iso: 'a disc image', lnk: 'a Windows shortcut', html: 'a web page', unknown: 'an unrecognised format',
};

function startsWith(bytes: Uint8Array, signature: number[], offset = 0): boolean {
  if (bytes.length < offset + signature.length) return false;
  return signature.every((b, i) => bytes[offset + i] === b);
}

function ascii(bytes: Uint8Array, start: number, length: number): string {
  let out = '';
  const end = Math.min(bytes.length, start + length);
  for (let i = start; i < end; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

/** Identify a file from its leading bytes, ignoring its name. */
export function sniffType(bytes: Uint8Array): Sniffed {
  if (startsWith(bytes, [0x4d, 0x5a])) return 'exe';
  if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04])) return 'zip';
  if (startsWith(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png';
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return 'jpeg';
  if (startsWith(bytes, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return 'lnk';
  const head = ascii(bytes, 0, 1024);
  if (head.startsWith('GIF87a') || head.startsWith('GIF89a')) return 'gif';
  if (head.startsWith('{\\rtf')) return 'rtf';
  if (head.includes('%PDF')) return 'pdf';
  if (ascii(bytes, 0x8001, 5) === 'CD001') return 'iso';
  // Skip a UTF-8 byte-order mark and leading whitespace before looking for markup.
  const text = head.replace(/^(?:ï»¿)?\s*/, '').toLowerCase();
  if (text.startsWith('<html') || text.startsWith('<!doctype html') || text.startsWith('<script')) return 'html';
  return 'unknown';
}

/** Lowercase final extension without the dot, or '' if there is none. */
export function extensionOf(name: string): string {
  const base = name.slice(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
  const dot = base.lastIndexOf('.');
  return dot <= 0 ? '' : base.slice(dot + 1).toLowerCase();
}

/** True for names like "invoice.pdf.exe": an extra extension hiding a dangerous one. */
export function hasDangerousDoubleExtension(name: string): boolean {
  const base = name.slice(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
  const parts = base.split('.').filter(Boolean);
  if (parts.length < 3) return false;
  const last = parts[parts.length - 1].toLowerCase();
  const previous = parts[parts.length - 2].toLowerCase();
  const disguise = previous in EXPECTED || previous === 'txt' || previous === 'csv';
  return disguise && (DANGEROUS_EXT.has(last) || last === 'html' || last === 'htm');
}

export function checkFileType(att: AttachmentInput): Finding[] {
  const bytes = att.bytes ?? new Uint8Array();
  const sniffed = sniffType(bytes);
  if (att.isInline && (sniffed === 'png' || sniffed === 'jpeg' || sniffed === 'gif')) return [];

  const ext = extensionOf(att.name);
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  if (DANGEROUS_EXT.has(ext)) {
    add('type-dangerous', 'high', `Files ending in .${ext} can run programs or commands on your computer.`);
  }
  if (HTML_EXT.has(ext)) {
    add('type-html', 'suspicious', 'This is a web page file, which is often used for fake sign-in pages.');
  }
  if (hasDangerousDoubleExtension(att.name)) {
    add('type-double-ext', 'high', 'The file name is written to look like a document but is really a different kind of file.');
  }

  const disguisedProgram = (sniffed === 'exe' || sniffed === 'lnk') && !DANGEROUS_EXT.has(ext);
  if (disguisedProgram) {
    add('type-disguised-exe', 'high', `This is really ${DESCRIPTION[sniffed]}, hidden behind a${ext ? ` .${ext}` : 'n unmarked'} name.`);
  } else if (sniffed === 'rtf' && (ext === 'doc' || ext === 'docx')) {
    add('type-rtf', 'suspicious', 'This is a rich-text file named as a Word document, a format often used in attacks.');
  } else {
    const expected = EXPECTED[ext];
    if (expected && expected !== sniffed && bytes.length > 0) {
      add('type-mismatch', 'suspicious', `The name says .${ext}, but the content is ${DESCRIPTION[sniffed]}.`);
    }
  }
  return findings;
}
