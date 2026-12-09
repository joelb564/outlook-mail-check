import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderError, renderLoading, renderReport } from '../src/render';
import type { Report } from '../src/types';

const HASH = 'a'.repeat(64);
const report = (overrides: Partial<Report> = {}): Report => ({
  verdict: 'no-problems', findings: [], notChecked: [], hashes: [], domains: [], ...overrides,
});

let root: HTMLElement;
beforeEach(() => {
  document.body.innerHTML = '';
  root = document.createElement('main');
  document.body.appendChild(root);
});

describe('renderReport', () => {
  it('shows "No problems found" and never says safe or clean', () => {
    renderReport(root, report());
    expect(root.querySelector('.verdict')?.textContent).toBe('No problems found');
    expect(root.textContent).not.toMatch(/\b(safe|clean)\b/i);
  });
  it('always shows the limitation sentence', () => {
    renderReport(root, report());
    expect(root.textContent).toContain('This check cannot prove an email is harmless.');
    renderReport(root, report({ verdict: 'high-risk', findings: [{ id: 'x', severity: 'high', area: 'sender', reason: 'Bad sender.' }] }));
    expect(root.textContent).toContain('This check cannot prove an email is harmless.');
  });
  it('shows the verdict wording and a class for each level', () => {
    renderReport(root, report({ verdict: 'high-risk', findings: [{ id: 'x', severity: 'high', area: 'sender', reason: 'Bad sender.' }] }));
    const v = root.querySelector('.verdict');
    expect(v?.textContent).toBe('High risk');
    expect(v?.classList.contains('verdict-high-risk')).toBe(true);
    expect(root.textContent).toContain('1 problem found');
  });
  it('groups findings under Sender, Links and Attachments', () => {
    renderReport(root, report({
      verdict: 'high-risk',
      findings: [
        { id: 'a', severity: 'high', area: 'sender', reason: 'Bad sender.' },
        { id: 'b', severity: 'suspicious', area: 'links', subject: 'evil.example', reason: 'Bad link.' },
        { id: 'c', severity: 'suspicious', area: 'attachment', subject: 'x.docm', reason: 'Has a macro.' },
      ],
    }));
    expect(Array.from(root.querySelectorAll('h2'), (h) => h.textContent)).toEqual(['Sender', 'Links', 'Attachments']);
    expect(root.textContent).toContain('3 problems found');
    expect(root.textContent).toContain('evil.example');
  });
  it('does not count info notes as problems', () => {
    renderReport(root, report({ findings: [{ id: 'auth-unknown', severity: 'info', area: 'sender', reason: 'Could not verify.' }] }));
    expect(root.querySelector('.verdict')?.textContent).toBe('No problems found');
    expect(root.textContent).toContain('Could not verify.');
    expect(root.textContent).not.toMatch(/\d+ problems? found/);
  });
  it('renders hostile names as literal text', () => {
    const evil = '<img src=x onerror="window.__x=1">.pdf';
    renderReport(root, report({
      verdict: 'suspicious',
      findings: [{ id: 'c', severity: 'suspicious', area: 'attachment', subject: evil, reason: `About ${evil}` }],
      hashes: [{ name: evil, sha256: HASH }],
      notChecked: [{ subject: evil, reason: evil }],
      domains: ['example.org'],
    }));
    expect(root.querySelector('img')).toBeNull();
    expect(root.querySelector('script')).toBeNull();
    expect(root.textContent).toContain(evil);
    expect((window as unknown as { __x?: number }).__x).toBeUndefined();
  });
  it('links each checked attachment to its VirusTotal page', () => {
    renderReport(root, report({ hashes: [{ name: 'a.pdf', sha256: HASH }] }));
    const link = root.querySelector<HTMLAnchorElement>(`a[href="https://www.virustotal.com/gui/file/${HASH}"]`);
    expect(link?.textContent).toBe('View on VirusTotal');
    expect(link?.rel).toContain('noopener');
    expect(link?.target).toBe('_blank');
    expect(root.textContent).toContain('a.pdf');
  });
  it('links each link domain to its VirusTotal page', () => {
    renderReport(root, report({ domains: ['example.org'] }));
    expect(root.querySelector('a[href="https://www.virustotal.com/gui/domain/example.org"]')).not.toBeNull();
  });
  it('shows a Not checked section only when something was skipped', () => {
    renderReport(root, report());
    expect(root.textContent).not.toContain('Not checked');
    renderReport(root, report({ notChecked: [{ subject: 'big.iso', reason: 'Larger than 25 MB.' }] }));
    expect(root.textContent).toContain('Not checked');
    expect(root.textContent).toContain('big.iso');
    expect(root.textContent).toContain('Larger than 25 MB.');
  });
  it('replaces the previous report', () => {
    renderReport(root, report({ notChecked: [{ subject: 'old.bin', reason: 'r' }] }));
    renderReport(root, report());
    expect(root.textContent).not.toContain('old.bin');
    expect(root.querySelectorAll('.verdict')).toHaveLength(1);
  });
});

describe('renderLoading and renderError', () => {
  it('show a status message', () => {
    renderLoading(root);
    expect(root.textContent).toContain('Checking');
    renderError(root, 'Could not check this email: nope');
    expect(root.textContent).toBe('Could not check this email: nope');
  });
});

describe('source rules', () => {
  it('never uses innerHTML or similar HTML-injecting APIs', () => {
    const walk = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
    for (const path of walk('src')) {
      expect(readFileSync(path, 'utf8'), path).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
    }
  });
});
