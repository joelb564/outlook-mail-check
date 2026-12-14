import { unzipSync } from 'fflate';
import type { AttachmentInput, Finding } from '../types';
import { readOleStream } from './cfb';
import { sniffType } from './filetype';

/** Archive members larger than this are never decompressed. */
export const MAX_ENTRY_BYTES = 10 * 1024 * 1024;

const AUTORUN_MARKERS = ['AutoOpen', 'Auto_Open', 'Document_Open', 'Workbook_Open', 'AutoExec'];
const EXTERNAL_KINDS = /attachedTemplate|oleObject|frame/;

const encoder = new TextEncoder();

function lower(byte: number): number {
  return byte >= 0x41 && byte <= 0x5a ? byte + 0x20 : byte;
}

/** Position of `needle` in `haystack` at or after `from`, or -1. */
export function indexOfBytes(
  haystack: Uint8Array,
  needle: Uint8Array | string,
  caseInsensitive = false,
  from = 0,
): number {
  const n = typeof needle === 'string' ? encoder.encode(needle) : needle;
  if (n.length === 0) return -1;
  const fold = caseInsensitive ? lower : (b: number) => b;
  const first = fold(n[0]);
  const last = haystack.length - n.length;
  outer: for (let i = from; i <= last; i++) {
    if (fold(haystack[i]) !== first) continue;
    for (let j = 1; j < n.length; j++) {
      if (fold(haystack[i + j]) !== fold(n[j])) continue outer;
    }
    return i;
  }
  return -1;
}

function utf16le(text: string): Uint8Array {
  const out = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) out[i * 2] = text.charCodeAt(i);
  return out;
}

export interface ZipListing {
  entries: { name: string; size: number }[];
  encrypted: boolean;
}

/**
 * List a zip's members without decompressing any of them, so a
 * "zip bomb" costs nothing. Returns null if the zip cannot be read.
 */
export function listZip(bytes: Uint8Array): ZipListing | null {
  const entries: { name: string; size: number }[] = [];
  try {
    unzipSync(bytes, {
      filter: (file) => {
        entries.push({ name: file.name, size: file.originalSize });
        return false;
      },
    });
  } catch {
    return null;
  }
  // Bit 0 of the general-purpose flags in the first local header marks encryption.
  const encrypted = bytes.length > 6 && (bytes[6] & 1) === 1;
  return { entries, encrypted };
}

/** Decompress one member, or null if it is missing, too large, or unreadable. */
export function readZipEntry(bytes: Uint8Array, name: string): Uint8Array | null {
  const entry = listZip(bytes)?.entries.find((e) => e.name === name);
  if (!entry || entry.size > MAX_ENTRY_BYTES) return null;
  try {
    return unzipSync(bytes, { filter: (file) => file.name === name })[name] ?? null;
  } catch {
    return null;
  }
}

function hasAutorunMarker(bytes: Uint8Array): boolean {
  return AUTORUN_MARKERS.some((marker) => indexOfBytes(bytes, marker, true) !== -1);
}

function checkModern(att: AttachmentInput, bytes: Uint8Array): Finding[] {
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  const listing = listZip(bytes);
  if (!listing) {
    add('office-unreadable', 'suspicious', 'The document is damaged or incomplete and could not be read.');
    return findings;
  }

  const macro = listing.entries.find((e) => e.name.toLowerCase().endsWith('vbaproject.bin'));
  if (macro) {
    const content = readZipEntry(bytes, macro.name);
    if (content && hasAutorunMarker(content)) {
      add('office-macro-autorun', 'high', 'Contains a macro (a small program) that runs automatically when the document is opened.');
    } else {
      add('office-macro', 'suspicious', 'Contains a macro, a small program that can run if you enable it.');
    }
  }

  const decoder = new TextDecoder();
  for (const entry of listing.entries) {
    if (!entry.name.toLowerCase().endsWith('.rels')) continue;
    const content = readZipEntry(bytes, entry.name);
    if (!content) continue;
    const relationships = decoder.decode(content).match(/<Relationship\b[^>]*>/g) ?? [];
    if (relationships.some((r) => /TargetMode\s*=\s*"External"/i.test(r) && EXTERNAL_KINDS.test(r))) {
      add('office-external-template', 'high', 'Loads extra content from the internet when opened, a common way to deliver malware.');
      break;
    }
  }

  if (listing.entries.some((e) => /(^|\/)embeddings\//i.test(e.name))) {
    add('office-ole-object', 'suspicious', 'Has another file embedded inside it.');
  }
  if (listing.entries.some((e) => /(^|\/)macrosheets\//i.test(e.name))) {
    add('office-xlm-macro', 'high', 'Contains an old-style Excel macro sheet, a hidden way to run commands that is rarely used legitimately.');
  }
  if (listing.entries.some((e) => /(^|\/)activeX\//i.test(e.name))) {
    add('office-activex', 'suspicious', 'Contains an embedded control (ActiveX) that can run code.');
  }
  // A DDE field makes Word or Excel run a command when the document opens.
  for (const entry of listing.entries) {
    if (!/^(word\/(document|header\d*|footer\d*)\.xml|xl\/worksheets\/[^/]+\.xml)$/i.test(entry.name)) continue;
    const content = readZipEntry(bytes, entry.name);
    if (content && (indexOfBytes(content, 'DDEAUTO') !== -1 || /<w:instrText[^>]*>\s*DDE\b/.test(decoder.decode(content)))) {
      add('office-dde', 'high', 'Contains a field that runs a command on your computer when the document is opened.');
      break;
    }
  }
  return findings;
}

/**
 * The sheets listed in an older Excel workbook (.xls). The workbook is a run
 * of records, each a two-byte kind and a two-byte length; the list of sheets
 * comes first, and each sheet says whether it is a worksheet, a chart or an
 * old-style (Excel 4.0) macro sheet.
 */
function legacyExcelSheets(bytes: Uint8Array): { macroSheet: boolean; macroSheetHidden: boolean; locked: boolean } | null {
  const book = readOleStream(bytes, ['Workbook', 'Book']);
  if (!book || book.length < 8 || book[0] !== 0x09 || book[1] !== 0x08) return null;
  const result = { macroSheet: false, macroSheetHidden: false, locked: false };
  for (let at = 0, records = 0; at + 4 <= book.length && records < 200_000; records++) {
    const kind = book[at] | (book[at + 1] << 8);
    const length = book[at + 2] | (book[at + 3] << 8);
    if (kind === 0x0a) break; // end of the workbook's opening section
    if (kind === 0x2f) result.locked = true;
    // In a locked workbook the sheet details are scrambled, so they cannot be trusted either way.
    if (kind === 0x85 && length >= 6 && !result.locked && book[at + 9] === 1) {
      result.macroSheet = true;
      if ((book[at + 8] & 3) !== 0) result.macroSheetHidden = true;
    }
    at += 4 + length;
  }
  return result;
}

function checkLegacy(att: AttachmentInput, bytes: Uint8Array): Finding[] {
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  if (indexOfBytes(bytes, utf16le('EncryptedPackage')) !== -1) {
    add('office-encrypted', 'suspicious', 'The document is password-protected, so its contents could not be checked.');
  }
  if (indexOfBytes(bytes, 'DDEAUTO') !== -1 || indexOfBytes(bytes, utf16le('DDEAUTO')) !== -1) {
    add('office-dde', 'high', 'Contains a field that runs a command on your computer when the document is opened.');
  }
  const sheets = legacyExcelSheets(bytes);
  if (sheets?.locked && !findings.some((f) => f.id === 'office-encrypted')) {
    add('office-encrypted', 'suspicious', 'The workbook is password-protected, so its contents could not be checked.');
  }
  if (sheets?.macroSheet) {
    add(
      'office-xlm-macro',
      'high',
      `Contains an old-style Excel macro sheet, a hidden way to run commands that is rarely used legitimately.${sheets.macroSheetHidden ? ' The sheet is hidden from view.' : ''}`,
    );
  }
  if (indexOfBytes(bytes, utf16le('_VBA_PROJECT')) !== -1) {
    if (hasAutorunMarker(bytes)) {
      add('office-macro-autorun', 'high', 'Contains a macro (a small program) that runs automatically when the document is opened.');
    } else {
      add('office-macro', 'suspicious', 'Contains a macro, a small program that can run if you enable it.');
    }
  }
  return findings;
}

/** Active content in an Office document, modern (zip-based) or older (OLE). */
export function checkOffice(att: AttachmentInput): Finding[] {
  const bytes = att.bytes ?? new Uint8Array();
  return sniffType(bytes) === 'ole' ? checkLegacy(att, bytes) : checkModern(att, bytes);
}
