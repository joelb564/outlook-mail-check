import type { Finding, Verdict } from './types';

export const VERDICT_TEXT: Record<Verdict, string> = {
  'high-risk': 'High risk',
  suspicious: 'Suspicious',
  'no-problems': 'No problems found',
};

/** The verdict is the worst severity present; info findings never count. */
export function verdict(findings: Finding[]): Verdict {
  if (findings.some((f) => f.severity === 'high')) return 'high-risk';
  if (findings.some((f) => f.severity === 'suspicious')) return 'suspicious';
  return 'no-problems';
}
