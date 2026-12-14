import type { AttachmentInput, Finding, NotChecked } from '../types';
import { DANGEROUS_EXT, extensionOf, hasDangerousDoubleExtension } from './filetype';
import { listZip } from './office';

export const MAX_ARCHIVE_ENTRIES = 500;
const MAX_NAMED = 5;
const NESTED_EXT = new Set(['zip', 'rar', '7z', 'iso', 'img']);

/** What is inside a zip archive, one level deep. Nothing is extracted. */
export function checkArchive(att: AttachmentInput): { findings: Finding[]; notChecked: NotChecked[] } {
  const findings: Finding[] = [];
  const notChecked: NotChecked[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'attachment', subject: att.name, reason });

  const listing = listZip(att.bytes ?? new Uint8Array());
  if (!listing) {
    add('archive-unreadable', 'suspicious', 'The archive is damaged or incomplete and could not be read.');
    return { findings, notChecked };
  }

  let entries = listing.entries;
  if (entries.length > MAX_ARCHIVE_ENTRIES) {
    entries = entries.slice(0, MAX_ARCHIVE_ENTRIES);
    notChecked.push({
      subject: att.name,
      reason: `Archive has more than ${MAX_ARCHIVE_ENTRIES} files; only the first ${MAX_ARCHIVE_ENTRIES} were checked.`,
    });
  }

  if (listing.encrypted) {
    add('archive-encrypted', 'suspicious', 'The archive is password-protected, a common way to hide malware from scanners.');
  }

  const dangerous = entries.filter(
    (e) => DANGEROUS_EXT.has(extensionOf(e.name)) || hasDangerousDoubleExtension(e.name),
  );
  for (const entry of dangerous.slice(0, MAX_NAMED)) {
    add('archive-dangerous', 'high', `Contains ${entry.name}, a file that can run programs or commands on your computer.`);
  }
  if (dangerous.length > MAX_NAMED) {
    add('archive-dangerous', 'high', `Contains ${dangerous.length - MAX_NAMED} more files of the same kind.`);
  }

  // A nested disc image is already reported as dangerous; avoid saying it twice.
  if (entries.some((e) => NESTED_EXT.has(extensionOf(e.name)) && !DANGEROUS_EXT.has(extensionOf(e.name)))) {
    add('archive-nested', 'suspicious', 'Contains another archive inside it, a way of hiding files from scanners.');
  }
  return { findings, notChecked };
}
