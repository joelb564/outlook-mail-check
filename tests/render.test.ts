import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderError, renderLoading, renderReport } from '../src/render';
import type { Report } from '../src/types';

const HASH = 'a'.repeat(64);
const report = (overrides: Partial<Report> = {}): Report => ({
  verdict: 'no-problems', findings: [], notChecked: [], hashes: [], domains: [], links: [], ...overrides,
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
      links: [{ text: evil, url: `https://example.org/${evil}`, host: 'example.org' }],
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
  it('lists where each link really goes, grouped by site', () => {
    renderReport(root, report({
      links: [
        { text: 'Sign in to your bank', url: 'https://evil.example.net/login?id=1', host: 'evil.example.net' },
        { text: '', url: 'https://evil.example.net/img', host: 'evil.example.net' },
        { text: 'Read more', url: 'https://example.org/a', host: 'example.org' },
      ],
    }));
    const headings = Array.from(root.querySelectorAll('h2'), (h) => h.textContent);
    expect(headings).toContain('Where the links go');
    const sites = Array.from(root.querySelectorAll('.link-site h3'), (h) => h.textContent);
    expect(sites).toEqual(['evil.example.net', 'example.org']);
    expect(root.textContent).toContain('Sign in to your bank');
    expect(root.textContent).toContain('https://evil.example.net/login?id=1');
    expect(root.textContent).toContain('(image or button)');
  });
  it('says when a link passes through a redirect service', () => {
    renderReport(root, report({ links: [{ text: 'x', url: 'https://example.org/a', host: 'example.org', via: 'www.google.com' }] }));
    expect(root.querySelector('.link-via')?.textContent).toBe('via www.google.com');
    renderReport(root, report({ links: [{ text: 'x', url: 'https://example.org/a', host: 'example.org' }] }));
    expect(root.querySelector('.link-via')).toBeNull();
  });
  it('never makes an email link clickable', () => {
    renderReport(root, report({ links: [{ text: 'x', url: 'https://evil.example.net/login', host: 'evil.example.net' }] }));
    for (const a of Array.from(root.querySelectorAll('a'))) {
      expect(a.href.startsWith('https://www.virustotal.com/gui/')).toBe(true);
    }
  });
  it('offers a VirusTotal lookup for each site', () => {
    renderReport(root, report({ links: [{ text: 'x', url: 'https://www.example.org/a', host: 'www.example.org' }] }));
    expect(root.querySelector('a[href="https://www.virustotal.com/gui/domain/www.example.org"]')).not.toBeNull();
  });
  it('shortens a very long address and caps a very long list', () => {
    const long = `https://example.org/${'a'.repeat(500)}`;
    const many = Array.from({ length: 120 }, (_, i) => ({ text: `t${i}`, url: `https://example.org/${i}`, host: 'example.org' }));
    renderReport(root, report({ links: [{ text: 'x', url: long, host: 'example.org' }, ...many] }));
    expect(root.textContent).not.toContain('a'.repeat(300));
    expect(root.querySelectorAll('.link-target')).toHaveLength(100);
    expect(root.textContent).toContain('and 21 more links');
  });
  it('omits the section when there are no links', () => {
    renderReport(root, report());
    expect(root.textContent).not.toContain('Where the links go');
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
