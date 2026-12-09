import { describe, expect, it } from 'vitest';
import { strToU8, zipSync } from 'fflate';
import { checkArchive } from '../src/checks/archive';
import type { AttachmentInput } from '../src/types';

const t = strToU8('x');
const run = (bytes: Uint8Array) =>
  checkArchive({ name: 'files.zip', size: bytes.length, isInline: false, kind: 'file', bytes } as AttachmentInput);

describe('checkArchive', () => {
  it('reports nothing for an archive of harmless files', () => {
    expect(run(zipSync({ 'a.txt': t, 'b.txt': t }))).toEqual({ findings: [], notChecked: [] });
  });
  it('flags a password-protected archive as suspicious', () => {
    const z = zipSync({ 'a.txt': t });
    z[6] |= 1;
    expect(run(z).findings.find((f) => f.id === 'archive-encrypted')?.severity).toBe('suspicious');
  });
  it('flags a dangerous file inside as high and names it', () => {
    const hit = run(zipSync({ 'docs/invoice.pdf.exe': t })).findings.find((f) => f.id === 'archive-dangerous');
    expect(hit?.severity).toBe('high');
    expect(hit?.reason).toContain('docs/invoice.pdf.exe');
  });
  it('lists at most five dangerous files and counts the rest', () => {
    const files = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`run${i}.js`, t]));
    const hits = run(zipSync(files)).findings.filter((f) => f.id === 'archive-dangerous');
    expect(hits).toHaveLength(6);
    expect(hits[5].reason).toContain('3 more');
  });
  it('flags an archive inside the archive as suspicious', () => {
    expect(run(zipSync({ 'inner.zip': t })).findings.find((f) => f.id === 'archive-nested')?.severity).toBe('suspicious');
  });
  it('flags a truncated archive as unreadable without throwing', () => {
    const r = run(zipSync({ 'a.txt': t }).slice(0, 20));
    expect(r.findings.find((f) => f.id === 'archive-unreadable')?.severity).toBe('suspicious');
  });
  it('checks only the first 500 files of a very large archive and says so', () => {
    const files: Record<string, Uint8Array> = {};
    for (let i = 0; i < 500; i++) files[`f${i}.txt`] = t;
    files['zz-last.exe'] = t;
    const r = run(zipSync(files));
    expect(r.notChecked).toEqual([
      { subject: 'files.zip', reason: 'Archive has more than 500 files; only the first 500 were checked.' },
    ]);
    expect(r.findings.filter((f) => f.id === 'archive-dangerous')).toHaveLength(0);
  });
});
