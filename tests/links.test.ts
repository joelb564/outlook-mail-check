import { describe, expect, it } from 'vitest';
import { checkLinks, extractLinks } from '../src/checks/links';
import { unwrapSafeLink } from '../src/domains';
import { ids, makeEmail } from './helpers';

const body = (href: string, text = 'Click here') => `<p><a href="${href}">${text}</a></p>`;
const run = (href: string, text?: string) => checkLinks(makeEmail({ bodyHtml: body(href, text) }));

describe('unwrapSafeLink', () => {
  it('returns the real destination of a Safe Links URL', () => {
    expect(
      unwrapSafeLink('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2Fa%3Fb%3D1&data=x'),
    ).toBe('https://example.org/a?b=1');
  });
  it('leaves other URLs alone', () => {
    expect(unwrapSafeLink('https://example.org/a')).toBe('https://example.org/a');
  });
});

describe('extractLinks', () => {
  it('returns http and https links with their text', () => {
    expect(extractLinks(body('https://example.org/a', 'Read more'))).toEqual([
      { href: 'https://example.org/a', text: 'Read more' },
    ]);
  });
  it('ignores mailto and javascript links', () => {
    const html = '<a href="mailto:a@example.org">m</a><a href="javascript:alert(1)">j</a>';
    expect(extractLinks(html)).toEqual([]);
  });
  it('does not execute or load anything from the body', () => {
    const html =
      '<script>window.__ran = true</script><img src="https://tracker.invalid/p.gif" onerror="window.__ran = true"><a href="https://example.org/">x</a>';
    expect(extractLinks(html)).toHaveLength(1);
    expect((window as unknown as { __ran?: boolean }).__ran).toBeUndefined();
    expect(document.querySelector('img')).toBeNull();
  });
});

describe('checkLinks', () => {
  it('reports nothing for an ordinary link', () => {
    const r = run('https://example.org/news');
    expect(r.findings).toEqual([]);
    expect(r.domains).toEqual(['example.org']);
  });
  it('flags link text that shows a different site as suspicious', () => {
    const r = run('https://evil.example.net/login', 'https://www.mybank.com/login');
    const hit = r.findings.find((f) => f.id === 'link-text-mismatch');
    expect(hit?.severity).toBe('suspicious');
    expect(hit?.subject).toBe('evil.example.net');
  });
  it('does not flag plain-word link text', () => {
    expect(ids(run('https://example.org/x', 'Click here').findings)).not.toContain('link-text-mismatch');
  });
  it('does not flag a link whose text is the same redirecting address written out in full', () => {
    const wrapped = 'https://www.google.com/url?q=http://example.org&amp;source=gmail&amp;sa=E';
    expect(ids(run(wrapped, wrapped).findings)).not.toContain('link-text-mismatch');
  });
  it('does not take a file name in the link text for a website', () => {
    for (const name of ['tool-2.1.0.zip', 'install.sh', 'setup.py', 'clip.mov', 'notes.md', 'main.rs', 'Report.app']) {
      expect(ids(run('https://example.org/files/x', name).findings), name).not.toContain('link-text-mismatch');
    }
  });
  it('still flags a written-out address that ends like a file type', () => {
    expect(ids(run('https://example.org/x', 'https://secure-login.zip/account').findings)).toContain('link-text-mismatch');
    expect(ids(run('https://example.org/x', 'www.docs.zip').findings)).toContain('link-text-mismatch');
  });
  it('still flags text that is a redirecting address leading somewhere else', () => {
    const r = run('https://example.net/x', 'https://www.google.com/url?q=http://example.org');
    expect(ids(r.findings)).toContain('link-text-mismatch');
  });
  it('does not mistake a file name or version number in link text for a website', () => {
    expect(ids(run('https://example.org/x', 'Invoice.pdf').findings)).not.toContain('link-text-mismatch');
    expect(ids(run('https://example.org/x', 'report.final.docx').findings)).not.toContain('link-text-mismatch');
    expect(ids(run('https://example.org/x', 'v2.0').findings)).not.toContain('link-text-mismatch');
  });
  it('does not flag text showing the same site', () => {
    expect(ids(run('https://mybank.com/login', 'www.mybank.com').findings)).not.toContain('link-text-mismatch');
  });
  it('flags a username trick as high', () => {
    const r = run('https://paypal.com@evil.example.net/');
    expect(r.findings.find((f) => f.id === 'link-userinfo')?.severity).toBe('high');
  });
  it('flags a lookalike destination as high', () => {
    const r = run('https://login.paypa1.com/');
    expect(r.findings.find((f) => f.id === 'link-lookalike')?.severity).toBe('high');
  });
  it('flags a raw IP address as suspicious', () => {
    const r = run('http://192.0.2.7/x');
    expect(r.findings.find((f) => f.id === 'link-ip')?.severity).toBe('suspicious');
  });
  it('flags a punycode host as suspicious', () => {
    const r = run('https://xn--e1awd7f.com/');
    expect(r.findings.find((f) => f.id === 'link-punycode')?.severity).toBe('suspicious');
  });
  it('flags a URL shortener as suspicious', () => {
    const r = run('https://bit.ly/3abc');
    expect(r.findings.find((f) => f.id === 'link-shortener')?.severity).toBe('suspicious');
  });
  it('checks the real destination behind Safe Links and never flags the rewrite', () => {
    const r = run('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2F192.0.2.7%2Fx&data=abc');
    expect(r.findings.find((f) => f.id === 'link-ip')?.subject).toBe('192.0.2.7');
    expect(JSON.stringify(r.findings)).not.toContain('safelinks');
    expect(r.domains).not.toContain('outlook.com');
  });
  it('reports the same host once', () => {
    const html = Array.from({ length: 5 }, () => body('http://192.0.2.7/x')).join('');
    const r = checkLinks(makeEmail({ bodyHtml: html }));
    expect(r.findings.filter((f) => f.id === 'link-ip')).toHaveLength(1);
  });
  it('survives a malformed href', () => {
    expect(() => run('https://exa mple.org:99999/')).not.toThrow();
  });
});

describe('checkLinks link list', () => {
  it('lists each link with its visible text and real destination', () => {
    const html = body('https://evil.example.net/login?id=1', 'Sign in to your bank') + body('https://example.org/a', 'Read more');
    expect(checkLinks(makeEmail({ bodyHtml: html })).links).toEqual([
      { text: 'Sign in to your bank', url: 'https://evil.example.net/login?id=1', host: 'evil.example.net' },
      { text: 'Read more', url: 'https://example.org/a', host: 'example.org' },
    ]);
  });
  it('shows the real destination behind a Safe Links wrapper', () => {
    const r = run('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2Fa&data=x', 'Open');
    expect(r.links).toEqual([
      { text: 'Open', url: 'https://example.org/a', host: 'example.org', via: 'eur01.safelinks.protection.outlook.com' },
    ]);
  });
  it('lists a repeated link once', () => {
    const html = body('https://example.org/a', 'One') + body('https://example.org/a', 'One');
    expect(checkLinks(makeEmail({ bodyHtml: html })).links).toHaveLength(1);
  });
  it('keeps links with no visible text, such as images', () => {
    const r = checkLinks(makeEmail({ bodyHtml: '<a href="https://example.org/a"><img src="x.png"></a>' }));
    expect(r.links).toEqual([{ text: '', url: 'https://example.org/a', host: 'example.org' }]);
  });
});

describe('checkLinks with redirect wrappers', () => {
  const wrap = (real: string) => `https://www.google.com/url?q=${real}&source=gmail&ust=1796908584621000&sa=E`;
  it('checks the real destination behind a Google redirect', () => {
    const html =
      body(wrap('http://192.0.2.7/login'), 'https://www.mybank.com/login') +
      body(wrap('https://paypal.com@mail-check-test.invalid/'), 'Sign in') +
      body(wrap('https://paypa1.invalid/'), 'Account') +
      body(wrap('https://xn--80ak6aa92e.invalid/'), 'Shop') +
      body(wrap('https://bit.ly/'), 'Offer') +
      body(wrap('https://www.example.org/'), 'An ordinary link');
    const r = checkLinks(makeEmail({ bodyHtml: html }));
    expect(ids(r.findings).sort()).toEqual(
      ['link-ip', 'link-lookalike', 'link-punycode', 'link-shortener', 'link-text-mismatch', 'link-userinfo'].sort(),
    );
    expect(r.findings.find((f) => f.id === 'link-text-mismatch')?.subject).toBe('192.0.2.7');
    expect(r.domains).not.toContain('google.com');
    expect(JSON.stringify(r.findings)).not.toContain('google');
  });
  it('lists the real destination and names the redirect it passes through', () => {
    const r = run(wrap('https://www.example.org/'), 'An ordinary link');
    expect(r.links).toEqual([
      { text: 'An ordinary link', url: 'https://www.example.org/', host: 'www.example.org', via: 'www.google.com' },
    ]);
  });
});

describe('checkLinks with tracking links', () => {
  it('judges and lists a Mandrill tracking link by its real destination', () => {
    const p = btoa(JSON.stringify({ s: 'sig', v: 2, p: JSON.stringify({ u: 1, v: 2, url: 'http://192.0.2.7/login', id: 'a' }) }));
    const r = run(`https://mandrillapp.com/track/click/1/192.0.2.7?p=${p}`, 'track your order');
    expect(r.findings.find((f) => f.id === 'link-ip')?.subject).toBe('192.0.2.7');
    expect(r.links).toEqual([{ text: 'track your order', url: 'http://192.0.2.7/login', host: '192.0.2.7', via: 'mandrillapp.com' }]);
  });
});
