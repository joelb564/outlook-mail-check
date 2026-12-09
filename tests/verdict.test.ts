import { describe, expect, it } from 'vitest';
import { verdict, VERDICT_TEXT } from '../src/verdict';
import type { Finding, Severity } from '../src/types';

const f = (severity: Severity): Finding => ({ id: 'x', severity, area: 'sender', reason: 'r' });

describe('verdict', () => {
  it('is no-problems for no findings', () => {
    expect(verdict([])).toBe('no-problems');
  });
  it('ignores info findings', () => {
    expect(verdict([f('info'), f('info')])).toBe('no-problems');
  });
  it('is suspicious when the worst finding is suspicious', () => {
    expect(verdict([f('info'), f('suspicious'), f('info')])).toBe('suspicious');
  });
  it('is high-risk when any finding is high', () => {
    expect(verdict([f('suspicious'), f('high'), f('suspicious')])).toBe('high-risk');
  });
  it('uses the exact verdict wording', () => {
    expect(VERDICT_TEXT).toEqual({
      'high-risk': 'High risk',
      suspicious: 'Suspicious',
      'no-problems': 'No problems found',
    });
  });
});
