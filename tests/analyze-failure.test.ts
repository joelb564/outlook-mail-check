import { describe, expect, it, vi } from 'vitest';
import { strToU8 } from 'fflate';

vi.mock('../src/checks/pdf', () => ({
  checkPdf: () => {
    throw new Error('boom');
  },
}));

import { analyze } from '../src/analyze';
import { makeEmail } from './helpers';

describe('analyze when a check crashes', () => {
  it('reports the failure for that attachment and still returns a report', async () => {
    const bytes = strToU8('%PDF-1.4\n%%EOF\n');
    const r = await analyze(
      makeEmail({
        attachments: [
          { name: 'a.pdf', size: bytes.length, isInline: false, kind: 'file', bytes },
          { name: 'setup.exe', size: 2, isInline: false, kind: 'file', bytes: new Uint8Array([0x4d, 0x5a]) },
        ],
      }),
    );
    expect(r.notChecked).toEqual([{ subject: 'a.pdf', reason: 'Check failed: boom' }]);
    expect(r.findings.some((f) => f.subject === 'setup.exe')).toBe(true);
  });
});
