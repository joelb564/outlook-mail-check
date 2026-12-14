import type { AttachmentInput, Finding } from '../types';

export type Sniffed =
  | 'exe' | 'zip' | 'ole' | 'pdf' | 'rtf' | 'png' | 'jpeg' | 'gif' | 'iso' | 'lnk' | 'html'
  | 'onenote' | 'cab' | 'rar' | '7z' | 'gzip' | 'xz' | 'bzip2' | 'bmp' | 'webp' | 'tiff' | 'unknown';

/**
 * Extensions for files that can run a program, script or command, install
 * software, or make Windows or macOS do so when opened. Anything that can
 * run something belongs here.
 */
export const DANGEROUS_EXT = new Set([
  // Programs and installers
  'exe', 'scr', 'com', 'pif', 'cpl', 'dll', 'msi', 'msp', 'mst', 'msu', 'msix', 'msixbundle', 'appx',
  'appxbundle', 'appinstaller', 'application', 'appref-ms', 'gadget', 'jar', 'jnlp', 'cab',
  // Scripts
  'bat', 'cmd', 'ps1', 'ps1xml', 'ps2', 'psm1', 'psd1', 'js', 'jse', 'vbs', 'vbe', 'vb', 'ws', 'wsf',
  'wsh', 'wsc', 'sct', 'hta', 'py', 'pyw', 'pyz', 'rb', 'pl', 'sh', 'bash',
  // Shortcuts and files that make Windows fetch or run something
  'lnk', 'url', 'website', 'scf', 'rdp', 'msc', 'reg', 'inf', 'chm', 'hlp', 'diagcab', 'diagpkg',
  'search-ms', 'searchconnector-ms', 'library-ms', 'settingcontent-ms', 'theme', 'themepack',
  // Disc and disk images, which hide their contents from scanners
  'iso', 'img', 'vhd', 'vhdx', 'wim',
  // Office add-ins, databases with code, data connections, OneNote
  'xll', 'wll', 'xlam', 'ppam', 'ade', 'adp', 'accde', 'mde', 'iqy', 'slk', 'one', 'onepkg',
  // macOS, Linux and phone installers
  'dmg', 'pkg', 'command', 'scpt', 'workflow', 'deb', 'rpm', 'apk',
  // Access databases and add-ins, which carry code
  'accdb', 'accda', 'accdr', 'accdt', 'accdu', 'mdb', 'mda', 'mdn', 'mdt', 'mdw', 'mdz', 'mad', 'maf', 'mag',
  'mam', 'maq', 'mar', 'mas', 'mat', 'mau', 'mav', 'maw',
  // Drivers, controls and other program files
  'ocx', 'sys', 'drv', 'xbap', 'pyc', 'pyo', 'pyzw', 'bas', 'prg', 'fxp', 'vsmacros', 'vsw', 'crx', 'xpi', 'vsix',
  // More scripts and command-shell files
  'psc1', 'psc2', 'psdm1', 'pssc', 'ps2xml', 'cdxml', 'msh', 'msh1', 'msh2', 'mshxml', 'msh1xml', 'msh2xml',
  'csh', 'ksh', 'shb', 'shs', 'asp', 'its', 'cnt', 'hpj', 'ins', 'isp', 'mcf', 'ops', 'osd', 'pcd', 'plg', 'prf',
  // More shortcuts, settings and files that make the computer connect somewhere
  'wsb', 'xnk', 'desklink', 'mydocs', 'mapimail', 'zfsendtotarget', 'printerexport', 'webpnp', 'grp', 'pst',
  'appcontent-ms', 'udl', 'cpx', 'inetloc', 'webloc', 'fileloc', 'terminal', 'msrcincident', 'job',
  // More disk images
  'vmdk', 'vdi', 'udf', 'daa',
]);

/** Certificates and key stores: installing one can make a computer trust fake websites or programs. */
export const CERTIFICATE_EXT = new Set(['cer', 'crt', 'der', 'p7b', 'p7c', 'pfx', 'p12', 'spc']);

/** Archive formats Mail Check cannot look inside. */
export const UNINSPECTED_ARCHIVE_EXT = new Set([
  'rar', '7z', 'gz', 'tgz', 'tar', 'bz2', 'xz', 'z', 'lzh', 'lha', 'ace', 'arj', 'uu', 'uue', '001',
]);

/** Types with nothing to run in them, which need no special check. */
export const PLAIN_EXT = new Set([
  'txt', 'csv', 'tsv', 'log', 'md', 'json', 'vcf', 'p7s', 'asc', 'sig', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp',
  'tif', 'tiff', 'heic', 'ico', 'mp3', 'mp4', 'm4a', 'wav', 'mov', 'avi', 'mkv', 'webm', 'ogg',
  // Stylesheets, settings and source text: nothing runs when these are opened.
  'css', 'scss', 'less', 'yml', 'yaml', 'toml', 'ini', 'cfg', 'conf', 'rst', 'tex', 'bib', 'sql', 'srt', 'vtt',
  'c', 'h', 'cpp', 'hpp', 'cs', 'java', 'kt', 'go', 'rs', 'ts', 'tsx', 'jsx', 'swift', 'r', 'lock', 'gitignore',
]);

/** True for a file with no ending that holds ordinary text and is not marked as a script. */
export function isPlainTextContent(bytes: Uint8Array): boolean {
  const head = bytes.subarray(0, 4096);
  if (head.length === 0 || (head[0] === 0x23 && head[1] === 0x21)) return false; // "#!" marks a script
  for (const byte of head) {
    if (byte < 0x09 || (byte > 0x0d && byte < 0x20) || byte === 0x7f) return false;
  }
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(head.length < 4096 ? head : head.subarray(0, 4090));
    return true;
  } catch {
    return false;
  }
}

export const HTML_EXT = new Set(['html', 'htm', 'shtml', 'svg', 'mht', 'mhtml', 'xhtml', 'xht']);
export const OFFICE_ZIP_EXT = new Set([
  'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'ppsx', 'ppsm', 'dotx', 'xltx', 'potx',
  'xlsb', 'sldx', 'sldm', 'vsdx', 'vsdm', 'vstx', 'vstm', 'vssx', 'vssm',
]);

const EXPECTED: Record<string, Sniffed> = {
  pdf: 'pdf',
  docx: 'zip', xlsx: 'zip', pptx: 'zip', docm: 'zip', xlsm: 'zip', pptm: 'zip',
  doc: 'ole', xls: 'ole', ppt: 'ole', msg: 'ole',
  png: 'png', jpg: 'jpeg', jpeg: 'jpeg', gif: 'gif', zip: 'zip',
};

const DESCRIPTION: Record<Sniffed, string> = {
  exe: 'a Windows program', zip: 'a zip archive', ole: 'an older Office document', pdf: 'a PDF',
  rtf: 'a rich-text document', png: 'a PNG image', jpeg: 'a JPEG image', gif: 'a GIF image',
  iso: 'a disc image', lnk: 'a Windows shortcut', html: 'a web page', onenote: 'a OneNote notebook',
  cab: 'a Windows installer archive', rar: 'a RAR archive', '7z': 'a 7-Zip archive', gzip: 'a gzip archive',
  xz: 'an XZ archive', bzip2: 'a bzip2 archive', bmp: 'a BMP image', webp: 'a WebP image', tiff: 'a TIFF image', unknown: 'an unrecognised format',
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
  if (startsWith(bytes, [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d])) return 'onenote';
  if (startsWith(bytes, [0x4d, 0x53, 0x43, 0x46])) return 'cab';
  if (startsWith(bytes, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return 'rar';
  if (startsWith(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
  if (startsWith(bytes, [0x1f, 0x8b])) return 'gzip';
  if (startsWith(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return 'xz';
  if (startsWith(bytes, [0x42, 0x5a, 0x68])) return 'bzip2';
  if (startsWith(bytes, [0x49, 0x49, 0x2a, 0x00]) || startsWith(bytes, [0x4d, 0x4d, 0x00, 0x2a])) return 'tiff';
  if (startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) && startsWith(bytes, [0x57, 0x45, 0x42, 0x50], 8)) return 'webp';
  // "BM" alone could be the start of ordinary text; a real BMP also has four zero bytes and a known header size.
  if (startsWith(bytes, [0x42, 0x4d]) && startsWith(bytes, [0, 0, 0, 0], 6) && [12, 40, 52, 56, 64, 108, 124].includes(bytes[14]) && startsWith(bytes, [0, 0, 0], 15)) return 'bmp';
  const head = ascii(bytes, 0, 1024);
  if (head.startsWith('GIF87a') || head.startsWith('GIF89a')) return 'gif';
  if (head.startsWith('{\\rtf')) return 'rtf';
  if (head.includes('%PDF')) return 'pdf';
  if (ascii(bytes, 0x8001, 5) === 'CD001') return 'iso';
  // Skip a UTF-8 byte-order mark and leading whitespace before looking for markup.
  const text = head.replace(/^(?:ï»¿)?\s*/, '').toLowerCase();
  if (/^<(html|!doctype html|script|svg|\?xml[^>]*>\s*<(svg|html))/.test(text) || /<script[\s>]/.test(text)) return 'html';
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

/** Characters that are invisible or reverse the reading direction, used to disguise a file's real ending. */
const HIDDEN_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/;
/** A run of spaces (or similar) before the final extension pushes it out of view. */
const PADDED_EXTENSION = /[\s\u00A0_]{5,}\.[^.\s]+$|[.\s]$/;

/** The ending a disguised file would normally carry, so the report can name what it really is. */
const REAL_ENDING: Partial<Record<Sniffed, string>> = {
  exe: 'an .exe file', lnk: 'a .lnk file', iso: 'an .iso file', onenote: 'a .one file', cab: 'a .cab file',
};

/** Content that is really a program, shortcut or container, whatever the name says. */
const DISGUISABLE: ReadonlySet<Sniffed> = new Set<Sniffed>(['exe', 'lnk', 'iso', 'onenote', 'cab']);
const UNINSPECTED_SNIFFED: ReadonlySet<Sniffed> = new Set<Sniffed>(['rar', '7z', 'gzip', 'xz', 'bzip2']);

/** True if this is an archive format Mail Check cannot open, judged by content or name. */
export function isUninspectedArchive(name: string, sniffed: Sniffed): boolean {
  return UNINSPECTED_SNIFFED.has(sniffed) || UNINSPECTED_ARCHIVE_EXT.has(extensionOf(name));
}

export function checkFileType(att: AttachmentInput): Finding[] {
  const bytes = att.bytes ?? new Uint8Array();
  const sniffed = sniffType(bytes);
  if (att.isInline && (sniffed === 'png' || sniffed === 'jpeg' || sniffed === 'gif')) return [];

  const ext = extensionOf(att.name);
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  if (HIDDEN_CHARS.test(att.name)) {
    add('name-hidden-chars', 'high', 'The file name contains invisible characters that disguise what kind of file it really is.');
  }
  if (PADDED_EXTENSION.test(att.name)) {
    add('name-padding', 'high', 'The file name is padded so that its real ending is pushed out of sight.');
  }
  if (DANGEROUS_EXT.has(ext)) {
    add('type-dangerous', 'high', `Files ending in .${ext} can run programs or commands on your computer.`);
  }
  if (CERTIFICATE_EXT.has(ext)) {
    add('type-certificate', 'suspicious', 'This is a security certificate. Installing one can make your computer trust fake websites or programs.');
  }
  if (HTML_EXT.has(ext)) {
    add('type-html', 'suspicious', 'This is a web page file, which is often used for fake sign-in pages.');
  }
  if (hasDangerousDoubleExtension(att.name)) {
    add('type-double-ext', 'high', 'The file name is written to look like a document but is really a different kind of file.');
  }

  const disguised = DISGUISABLE.has(sniffed) && !DANGEROUS_EXT.has(ext);
  if (disguised) {
    add('type-disguised-exe', 'high', `This is really ${DESCRIPTION[sniffed]} (${REAL_ENDING[sniffed] ?? 'a different kind of file'}), hidden behind a${ext ? ` .${ext}` : 'n unmarked'} name.`);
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
