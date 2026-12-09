import { Unzlib } from 'fflate';
import type { AttachmentInput, Finding } from '../types';
import { DANGEROUS_EXT } from './filetype';
import { indexOfBytes } from './office';

const MAX_INFLATED_BYTES = 8 * 1024 * 1024;
const MAX_OBJECT_STREAMS = 200;
const latin1 = new TextDecoder('latin1');

/** Inflate zlib data in small steps, giving up if it grows past the cap. */
function inflateCapped(data: Uint8Array, cap: number): Uint8Array | null {
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    const stream = new Unzlib((chunk) => {
      total += chunk.length;
      if (total > cap) throw new Error('too large');
      chunks.push(chunk);
    });
    const STEP = 4096;
    for (let at = 0; at < data.length; at += STEP) {
      stream.push(data.subarray(at, at + STEP), at + STEP >= data.length);
    }
  } catch {
    return null;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/**
 * The parts of a PDF where its structure is written: everything outside
 * stream data, plus the contents of compressed object streams, where
 * modern PDFs keep most of their structure. Image and font data is left
 * out, since random bytes there can look like anything.
 */
function structureText(bytes: Uint8Array): string {
  const parts: string[] = [];
  let position = 0;
  let inflated = 0;
  let objectStreams = 0;
  for (;;) {
    const keyword = indexOfBytes(bytes, 'stream', false, position);
    if (keyword === -1) break;
    const isEnd = keyword >= 3 && latin1.decode(bytes.subarray(keyword - 3, keyword)) === 'end';
    let dataStart = keyword + 6;
    if (bytes[dataStart] === 0x0d) dataStart++;
    if (isEnd || bytes[dataStart] !== 0x0a) {
      // The word "stream" in ordinary text, or a stray "endstream".
      parts.push(latin1.decode(bytes.subarray(position, keyword + 6)));
      position = keyword + 6;
      continue;
    }
    dataStart++;
    const before = latin1.decode(bytes.subarray(position, keyword));
    parts.push(before);
    const end = indexOfBytes(bytes, 'endstream', false, dataStart);
    const dataEnd = end === -1 ? bytes.length : end;

    const dictionary = before.slice(Math.max(0, before.lastIndexOf('obj')));
    if (/\/ObjStm\b/.test(dictionary) && /\/FlateDecode\b/.test(dictionary) && objectStreams < MAX_OBJECT_STREAMS) {
      objectStreams++;
      const content = inflateCapped(bytes.subarray(dataStart, dataEnd), MAX_INFLATED_BYTES - inflated);
      if (content) {
        inflated += content.length;
        parts.push('\n', latin1.decode(content), '\n');
      }
    }
    if (end === -1) break;
    position = end + 9;
  }
  if (position < bytes.length) parts.push(latin1.decode(bytes.subarray(position)));
  return parts.join('');
}

/** PDF names may spell any character as #XX. Undo that, and report whether it hid a letter or digit. */
function decodeNames(text: string): { text: string; disguised: boolean } {
  let disguised = false;
  const decoded = text.replace(/\/[^\s/<>[\]()%]*#[0-9a-fA-F]{2}[^\s/<>[\]()%]*/g, (name) =>
    name.replace(/#([0-9a-fA-F]{2})/g, (_, hex: string) => {
      const char = String.fromCharCode(parseInt(hex, 16));
      if (/[a-zA-Z0-9]/.test(char)) disguised = true;
      return char;
    }),
  );
  return { text: decoded, disguised };
}

const hasName = (text: string, name: string) => new RegExp(`/${name}(?![A-Za-z])`).test(text);

/** Web addresses of the clickable links in a PDF (those stored as plain text). */
export function pdfLinks(att: AttachmentInput): string[] {
  const text = structureText(att.bytes ?? new Uint8Array());
  const links = new Set<string>();
  for (const match of text.matchAll(/\/URI\s*\(((?:\\.|[^\\)]){1,2000})\)/g)) {
    links.add(match[1].replace(/\\(.)/g, '$1').trim());
  }
  return [...links].slice(0, 200);
}

/** Active content in a PDF, found by its name tokens. The PDF is never rendered. */
export function checkPdf(att: AttachmentInput): Finding[] {
  const bytes = att.bytes ?? new Uint8Array();
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  const { text, disguised } = decodeNames(structureText(bytes));

  const launch = hasName(text, 'Launch');
  const script = hasName(text, 'JavaScript') || hasName(text, 'JS');
  if (launch) {
    // A launch action can open any file. Opening another document is a
    // legitimate (if dated) feature; a Windows command or a program is not.
    const targets = [...text.matchAll(/\/U?F\s*\(((?:\\.|[^\\)]){1,500})\)/g)].map((m) => m[1].toLowerCase());
    const runsProgram =
      hasName(text, 'Win') || targets.some((t) => DANGEROUS_EXT.has(t.slice(t.lastIndexOf('.') + 1).trim()));
    if (runsProgram) add('pdf-launch', 'high', 'Tries to start a program on your computer when opened.');
    else add('pdf-launch', 'suspicious', 'Contains a link that opens another file on your computer instead of a web page.');
  }
  if (script) add('pdf-javascript', 'suspicious', 'Contains script code, which ordinary documents rarely need.');
  if ((launch || script) && (hasName(text, 'OpenAction') || hasName(text, 'AA'))) {
    add('pdf-openaction', 'suspicious', 'Is set to run that code automatically as soon as it is opened.');
  }
  if (hasName(text, 'EmbeddedFile')) {
    add('pdf-embedded-file', 'suspicious', 'Has another file embedded inside it.');
  }
  if (disguised) {
    add('pdf-obfuscated', 'suspicious', 'Spells its internal labels in a disguised way, which is done to hide content from scanners.');
  }
  if (hasName(text, 'Encrypt')) {
    add('pdf-encrypted', 'info', 'The PDF is encrypted, so parts of it could not be checked. Statements and forms are often like this.');
  }
  let end = bytes.length;
  while (end > 0 && (bytes[end - 1] === 0x00 || bytes[end - 1] === 0x20 || bytes[end - 1] === 0x0a || bytes[end - 1] === 0x0d)) end--;
  const tail = bytes.subarray(Math.max(0, end - 2048), end);
  if (indexOfBytes(tail, '%%EOF') === -1) {
    add('pdf-unreadable', 'suspicious', 'The PDF is damaged or incomplete and could not be fully read.');
  }
  return findings;
}
