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

describe('the look of the report', () => {
  const high = { id: 'a', severity: 'high' as const, area: 'links' as const, subject: 'evil.example.net', reason: 'Bad link.' };
  it('says what to do for each verdict, without calling anything safe', () => {
    renderReport(root, report({ verdict: 'high-risk', findings: [high] }));
    expect(root.querySelector('.advice')?.textContent).toMatch(/Do not open/);
    renderReport(root, report({ verdict: 'suspicious', findings: [{ ...high, severity: 'suspicious' }] }));
    expect(root.querySelector('.advice')?.textContent).toMatch(/careful/i);
    renderReport(root, report());
    expect(root.querySelector('.advice')?.textContent).toMatch(/Nothing was flagged/);
    expect(root.textContent).not.toMatch(/\b(safe|clean)\b/i);
  });
  it('labels each finding with its level', () => {
    renderReport(root, report({
      verdict: 'high-risk',
      findings: [high, { ...high, id: 'b', severity: 'suspicious' }, { ...high, id: 'c', severity: 'info' }],
    }));
    expect(Array.from(root.querySelectorAll('.finding .tag'), (t) => t.textContent)).toEqual(['High', 'Suspicious', 'Note']);
    expect(root.querySelector('.finding-high .tag')?.classList.contains('tag-high')).toBe(true);
  });
  it('counts the problems in each section beside its heading', () => {
    renderReport(root, report({
      verdict: 'high-risk',
      findings: [high, { ...high, id: 'b', severity: 'suspicious' }, { ...high, id: 'c', severity: 'info' }, { id: 'd', severity: 'info', area: 'sender', reason: 'Note.' }],
    }));
    const counts = Array.from(root.querySelectorAll('.card-head'), (h) => [h.querySelector('h2')?.textContent, h.querySelector('.count')?.textContent ?? null]);
    expect(counts).toEqual([['Sender', null], ['Links', '2']]);
    expect(root.querySelector('.card-head .count')?.classList.contains('count-high')).toBe(true);
  });
  it('summarises what was looked at', () => {
    renderReport(root, report({
      hashes: [{ name: 'a.pdf', sha256: HASH }],
      links: [{ text: 'x', url: 'https://example.org/a', host: 'example.org' }, { text: 'y', url: 'https://example.org/b', host: 'example.org' }],
      notChecked: [{ subject: 'big.iso', reason: 'Larger than 25 MB.' }],
    }));
    expect(Array.from(root.querySelectorAll('.stats .chip'), (c) => c.textContent)).toEqual(['2 links', '1 attachment', '1 not checked']);
    renderReport(root, report());
    expect(root.querySelector('.stats')).toBeNull();
  });
  it('puts sites with a problem first and marks them', () => {
    renderReport(root, report({
      verdict: 'high-risk',
      findings: [high],
      links: [
        { text: 'a', url: 'https://example.org/a', host: 'example.org' },
        { text: 'b', url: 'https://evil.example.net/b', host: 'evil.example.net' },
      ],
    }));
    const sites = Array.from(root.querySelectorAll('.link-site'));
    expect(sites.map((s) => s.querySelector('h3')?.textContent)).toEqual(['evil.example.net', 'example.org']);
    expect(sites[0].classList.contains('link-site-high')).toBe(true);
    expect(sites[0].querySelector('.tag')?.textContent).toBe('High');
    expect(sites[1].querySelector('.tag')).toBeNull();
  });
  it('folds away ordinary sites when there are many, keeping flagged ones open', () => {
    const links = Array.from({ length: 9 }, (_, i) => ({ text: `t${i}`, url: `https://s${i}.example.org/`, host: `s${i}.example.org` }));
    renderReport(root, report({ verdict: 'high-risk', findings: [{ ...high, subject: 's4.example.org' }], links }));
    const open = Array.from(root.querySelectorAll<HTMLDetailsElement>('details.link-site')).filter((d) => d.open);
    expect(open.map((d) => d.querySelector('h3')?.textContent)).toEqual(['s4.example.org']);
    renderReport(root, report({ links: links.slice(0, 3) }));
    expect(Array.from(root.querySelectorAll<HTMLDetailsElement>('details.link-site')).every((d) => d.open)).toBe(true);
  });
  it('does not call an archive problem-free when a file inside it has a problem', () => {
    renderReport(root, report({
      verdict: 'high-risk',
      findings: [{ id: 'm', severity: 'high', area: 'attachment', subject: 'a.docm (inside files.zip)', reason: 'Has a macro.' }],
      hashes: [{ name: 'files.zip', sha256: HASH }, { name: 'clean.pdf', sha256: HASH }],
    }));
    const blocks = Array.from(root.querySelectorAll('.attachment'));
    const zip = blocks.find((b) => b.querySelector('h3')?.textContent === 'files.zip')!;
    expect(zip.textContent).not.toContain('No problems found in this file.');
    expect(zip.textContent).toContain('Problems were found in files inside it.');
    expect(zip.classList.contains('attachment-high')).toBe(true);
    expect(blocks.find((b) => b.querySelector('h3')?.textContent === 'clean.pdf')!.textContent).toContain('No problems found in this file.');
  });
  it('draws its icons itself, with nothing loaded from elsewhere', () => {
    renderReport(root, report({ verdict: 'high-risk', findings: [high], hashes: [{ name: 'a.pdf', sha256: HASH }] }));
    expect(root.querySelector('.verdict-card svg')).not.toBeNull();
    expect(root.querySelectorAll('img, link, iframe, use, image')).toHaveLength(0);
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
