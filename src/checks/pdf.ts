import type { AttachmentInput, Finding } from '../types';
import { indexOfBytes } from './office';

function isLetter(byte: number | undefined): boolean {
  return byte !== undefined && ((byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a));
}

/** True if the PDF uses the name token `/name` (not merely a longer name starting with it). */
function hasName(bytes: Uint8Array, name: string): boolean {
  const token = `/${name}`;
  let at = indexOfBytes(bytes, token);
  while (at !== -1) {
    if (!isLetter(bytes[at + token.length])) return true;
    at = indexOfBytes(bytes, token, false, at + 1);
  }
  return false;
}

/** Active content in a PDF, found by its name tokens. The PDF is never rendered. */
export function checkPdf(att: AttachmentInput): Finding[] {
  const bytes = att.bytes ?? new Uint8Array();
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  const launch = hasName(bytes, 'Launch');
  const script = hasName(bytes, 'JavaScript') || hasName(bytes, 'JS');
  if (launch) add('pdf-launch', 'high', 'Tries to start a program on your computer when opened.');
  if (script) add('pdf-javascript', 'suspicious', 'Contains script code, which ordinary documents rarely need.');
  if ((launch || script) && (hasName(bytes, 'OpenAction') || hasName(bytes, 'AA'))) {
    add('pdf-openaction', 'suspicious', 'Is set to run that code automatically as soon as it is opened.');
  }
  if (hasName(bytes, 'EmbeddedFile')) {
    add('pdf-embedded-file', 'suspicious', 'Has another file embedded inside it.');
  }
  const tail = bytes.subarray(Math.max(0, bytes.length - 2048));
  if (indexOfBytes(tail, '%%EOF') === -1) {
    add('pdf-unreadable', 'suspicious', 'The PDF is damaged or incomplete and could not be fully read.');
  }
  return findings;
}
