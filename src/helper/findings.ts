import type { Finding, NotChecked, Report } from '../types';
import { verdict } from '../verdict';
import type { HelperResults } from './protocol';

const HELPER_IDS = new Set(['defender-threat', 'vt-file', 'vt-domain', 'sandbox-activity']);
const HELPER_NOTES = [
  'Microsoft Defender could not scan this file.',
  'Not looked up on VirusTotal (the free key allows 4 lookups a minute).',
  'The VirusTotal lookup failed.',
];

/** Add what the Windows helper found to the panel's report and work the verdict out again. */
export function mergeHelperResults(report: Report, results: HelperResults): Report {
  const findings: Finding[] = report.findings.filter((f) => !HELPER_IDS.has(f.id));
  const notChecked: NotChecked[] = report.notChecked.filter((n) => !HELPER_NOTES.includes(n.reason));
  const nameOf = (sha256: string) =>
    results.files.find((f) => f.sha256 === sha256)?.name ?? report.hashes.find((h) => h.sha256 === sha256)?.name ?? sha256;

  for (const file of results.files) {
    if (file.defender.status === 'threat') {
      findings.push({
        id: 'defender-threat',
        severity: 'high',
        area: 'attachment',
        subject: file.name,
        reason: `Microsoft Defender identifies this file as ${file.defender.threat ?? 'a threat'}.`,
      });
    } else if (file.defender.status === 'error') {
      notChecked.push({ subject: file.name, reason: HELPER_NOTES[0] });
    }
  }

  for (const lookup of results.lookups) {
    const isFile = lookup.kind === 'file';
    const subject = isFile ? nameOf(lookup.value) : lookup.value;
    if (lookup.status === 'not-checked') notChecked.push({ subject, reason: HELPER_NOTES[1] });
    else if (lookup.status === 'error') notChecked.push({ subject, reason: HELPER_NOTES[2] });
    else if (lookup.status === 'found' && (lookup.malicious > 0 || lookup.suspicious > 0)) {
      const count = lookup.malicious || lookup.suspicious;
      findings.push({
        id: isFile ? 'vt-file' : 'vt-domain',
        // One or two scanners out of seventy are often wrong; three or more rarely are.
        severity: lookup.malicious >= 3 ? 'high' : 'suspicious',
        area: isFile ? 'attachment' : 'links',
        subject,
        reason: `${count} of ${lookup.engines} security scanners on VirusTotal ${count === 1 ? 'flags' : 'flag'} this ${isFile ? 'file' : 'site'}.`,
      });
    }
  }

  for (const file of results.activity ?? []) {
    for (const seen of file.findings) {
      findings.push({ id: 'sandbox-activity', severity: seen.severity, area: 'attachment', subject: file.name, reason: `In the sandbox: ${seen.text}` });
    }
  }
  return { ...report, findings, notChecked, verdict: verdict(findings) };
}
