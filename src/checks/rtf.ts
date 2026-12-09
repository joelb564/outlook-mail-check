import type { AttachmentInput, Finding } from '../types';
import { indexOfBytes } from './office';

/** Active content in a rich-text (RTF) file, a long-standing vehicle for Office exploits. */
export function checkRtf(att: AttachmentInput): Finding[] {
  const bytes = att.bytes ?? new Uint8Array();
  const findings: Finding[] = [];
  const add = (id: string, reason: string) =>
    findings.push({ id, severity: 'high', area: 'attachment', subject: att.name, reason });

  if (indexOfBytes(bytes, '\\objdata', true) !== -1 || indexOfBytes(bytes, '\\objemb', true) !== -1 || indexOfBytes(bytes, '\\objupdate', true) !== -1) {
    add('rtf-object', 'Has another file or program embedded inside it, the usual way rich-text files carry attacks.');
  }
  const template = indexOfBytes(bytes, '\\template', true);
  if (template !== -1) {
    const after = new TextDecoder('latin1').decode(bytes.subarray(template, template + 400));
    if (/https?:|\\\\\\\\|file:/i.test(after)) {
      add('rtf-remote-template', 'Loads extra content from the internet when opened, a common way to deliver malware.');
    }
  }
  return findings;
}
