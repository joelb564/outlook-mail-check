import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const BASE = 'https://example.github.io/x';
const build = (env: Record<string, string | undefined>) => {
  const out = join(mkdtempSync(join(tmpdir(), 'manifest-')), 'manifest.xml');
  execFileSync('node', ['scripts/build-manifest.mjs', out], { env: { ...process.env, ...env }, stdio: 'pipe' });
  return readFileSync(out, 'utf8');
};

describe('build-manifest', () => {
  it('produces well-formed XML with no placeholders left', () => {
    const xml = build({ ADDIN_BASE_URL: BASE });
    expect(xml).not.toContain('{{');
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    expect(doc.querySelector('parsererror')).toBeNull();
    expect(doc.documentElement.nodeName).toBe('OfficeApp');
  });
  it('asks only for permission to read the open item', () => {
    expect(build({ ADDIN_BASE_URL: BASE })).toContain('<Permissions>ReadItem</Permissions>');
  });
  it('requires Mailbox 1.8', () => {
    expect(build({ ADDIN_BASE_URL: BASE })).toMatch(/<Set Name="Mailbox" MinVersion="1\.8"\s*\/>/);
  });
  it('points every add-in URL at the base URL', () => {
    const xml = build({ ADDIN_BASE_URL: BASE });
    const urls = [...xml.matchAll(/(?:DefaultValue|SourceLocation[^>]*DefaultValue)="(https:\/\/[^"]+)"/g)].map((m) => m[1]);
    expect(urls.length).toBeGreaterThanOrEqual(5);
    for (const url of urls) expect(url.startsWith(`${BASE}/`)).toBe(true);
  });
  it('accepts a trailing slash on the base URL', () => {
    expect(build({ ADDIN_BASE_URL: `${BASE}/` })).not.toContain('x//');
  });
  it('fails when the base URL is missing or not https', () => {
    expect(() => build({ ADDIN_BASE_URL: '' })).toThrow();
    expect(() => build({ ADDIN_BASE_URL: 'http://example.org' })).toThrow();
  });
});
