import { describe, expect, it } from 'vitest';
import { checkUrl } from '../src/checks/links';
import { resolveDestination } from '../src/domains';
import { ids } from './helpers';

const check = (href: string) => checkUrl(href, '');
const find = (href: string, id: string) => check(href).findings.find((f) => f.id === id);

describe('links that download a file', () => {
  it('flags a link straight to a program as high', () => {
    const hit = find('https://files.example.org/tools/Invoice.EXE?x=1', 'link-download');
    expect(hit?.severity).toBe('high');
    expect(hit?.reason).toContain('.exe');
  });
  it.each(['iso', 'msi', 'lnk', 'hta', 'vbs', 'scr', 'bat', 'ps1', 'dmg', 'apk', 'jar', 'img', 'one'])('flags .%s', (ext) => {
    expect(find(`https://example.org/a/file.${ext}`, 'link-download')?.severity).toBe('high');
  });
  it('flags a link to an archive or macro document as suspicious', () => {
    expect(find('https://example.org/docs.zip', 'link-download')?.severity).toBe('suspicious');
    expect(find('https://example.org/a%2Erar', 'link-download')?.severity).toBe('suspicious');
    expect(find('https://example.org/report.docm', 'link-download')?.severity).toBe('suspicious');
  });
  it('leaves ordinary pages and web scripts alone', () => {
    for (const href of ['https://example.org/', 'https://example.org/page.html', 'https://example.org/cgi/app.pl', 'https://example.org/a.php?f=x.exe', 'https://example.org/app.js', 'https://example.org/report.pdf', 'https://example.org/v1.2/']) {
      expect(ids(check(href).findings), href).not.toContain('link-download');
    }
  });
});

describe('free hosting and tunnels', () => {
  it.each(['a.pages.dev', 'x.workers.dev', 'abc.trycloudflare.com', 'a1.ngrok-free.app', 'x.ngrok.io', 'me.github.io', 'x.vercel.app', 'x.netlify.app', 'x.web.app', 'x.firebaseapp.com', 'x.duckdns.org', 'ipfs.io', 'x.ipfs.dweb.link', 'x.blob.core.windows.net', 'x.azurewebsites.net', 'x.herokuapp.com', 'x.glitch.me', 'x.r2.dev'])(
    'flags %s as suspicious',
    (host) => {
      const hit = find(`https://${host}/login`, 'link-free-hosting');
      expect(hit?.severity).toBe('suspicious');
    },
  );
  it.each(['x.wixsite.com', 'x.weebly.com', 'x.blogspot.com', 'x.webflow.io', 'sites.google.com', 'x.notion.site', 'x.carrd.co'])('notes the site builder %s without raising the verdict', (host) => {
    expect(find(`https://${host}/a`, 'link-free-hosting')?.severity).toBe('info');
  });
  it('does not flag the service\'s own site or ordinary sites', () => {
    for (const href of ['https://pages.dev/', 'https://github.io/', 'https://www.example.org/pages.dev', 'https://vercel.app.example.org/']) {
      expect(ids(check(href).findings), href).not.toContain('link-free-hosting');
    }
  });
  it('flags a brand name on free hosting as high', () => {
    const hit = find('https://microsoft-login.pages.dev/', 'link-lookalike');
    expect(hit?.severity).toBe('high');
    expect(hit?.reason).toContain('microsoft');
    expect(find('https://secure.paypa1.web.app/', 'link-lookalike')?.severity).toBe('high');
    expect(find('https://dhl.tracking.netlify.app/', 'link-lookalike')?.severity).toBe('high');
  });
  it('does not call an ordinary name on free hosting a lookalike', () => {
    expect(ids(check('https://my-project.pages.dev/').findings)).not.toContain('link-lookalike');
  });
});

describe('brand names in front of someone else\'s site', () => {
  it('flags a brand used as a subdomain of another site', () => {
    const hit = find('https://paypal.com.account-check.example.net/login', 'link-brand-subdomain');
    expect(hit?.severity).toBe('suspicious');
    expect(hit?.reason).toContain('paypal');
    expect(hit?.reason).toContain('example.net');
    expect(find('https://login.microsoft-secure.example.net/', 'link-brand-subdomain')?.severity).toBe('suspicious');
  });
  it('leaves the brand\'s own sites and unrelated subdomains alone', () => {
    for (const href of ['https://login.microsoft.com/', 'https://www.paypal.co.uk/', 'https://mail.example.org/', 'https://applesauce.example.org/', 'https://pineapple.example.org/']) {
      expect(ids(check(href).findings), href).not.toContain('link-brand-subdomain');
    }
  });
});

describe('addresses that look like file names', () => {
  it.each(['zip', 'mov'])('flags a site ending in .%s', (tld) => {
    const hit = find(`https://invoice-2026.${tld}/`, 'link-file-tld');
    expect(hit?.severity).toBe('suspicious');
    expect(hit?.reason).toContain(`.${tld}`);
  });
  it('does not flag ordinary endings', () => {
    expect(ids(check('https://example.com/a.zip.html').findings)).not.toContain('link-file-tld');
  });
});

describe('file-sharing and form services', () => {
  it.each(['https://contoso-my.sharepoint.com/:b:/g/x', 'https://1drv.ms/b/x', 'https://drive.google.com/file/d/x', 'https://docs.google.com/forms/d/x', 'https://www.dropbox.com/s/x', 'https://we.tl/t-x', 'https://forms.office.com/r/x', 'https://app.box.com/s/x', 'https://mega.nz/file/x', 'https://form.jotform.com/1'])(
    'notes that what is behind %s was not checked',
    (href) => {
      const hit = find(href, 'link-file-share');
      expect(hit?.severity).toBe('info');
      expect(hit?.reason).toMatch(/not checked/);
    },
  );
  it('says nothing for ordinary sites', () => {
    expect(ids(check('https://www.google.com/search?q=x').findings)).not.toContain('link-file-share');
    expect(ids(check('https://example.org/').findings)).not.toContain('link-file-share');
  });
});

describe('more link shorteners', () => {
  it.each(['tiny.cc', 'rb.gy', 'shorturl.at', 't.ly', 'buff.ly', 'lnkd.in', 'qrco.de', 'v.gd', 's.id', 'cutt.us', 'bit.do', 'tiny.one', 'reurl.cc', 'l.ead.me'])('flags %s', (host) => {
    expect(find(`https://${host}/abc`, 'link-shortener')?.severity).toBe('suspicious');
  });
});

describe('redirects through trusted sites', () => {
  const dest = (href: string) => resolveDestination(href);
  it('follows Google AMP links', () => {
    expect(dest('https://www.google.com/amp/s/evil.example.net/login?x=1')).toEqual({ url: 'https://evil.example.net/login?x=1', via: 'www.google.com' });
    expect(dest('https://www.google.co.uk/amp/evil.example.net/a').url).toBe('http://evil.example.net/a');
    expect(dest('https://evil-example-net.cdn.ampproject.org/c/s/evil.example.net/a').url).toBe('https://evil.example.net/a');
  });
  it('does not treat other Google paths as redirects', () => {
    expect(dest('https://www.google.com/amp/').via).toBeNull();
    expect(dest('https://www.google.com/maps/place/x').via).toBeNull();
    expect(dest('https://example.org/amp/s/evil.example.net/').via).toBeNull();
  });
  it('follows Bing click links', () => {
    const encoded = btoa('https://evil.example.net/a').replace(/=+$/, '');
    expect(dest(`https://www.bing.com/ck/a?!&&p=abc&u=a1${encoded}&ntb=1`)).toEqual({ url: 'https://evil.example.net/a', via: 'www.bing.com' });
  });
  it('follows more redirect parameters', () => {
    expect(dest('https://www.googleadservices.com/pagead/aclk?sa=L&adurl=https://evil.example.net/').url).toBe('https://evil.example.net/');
    expect(dest('https://example.org/out?redirect_to=https%3A%2F%2Fevil.example.net%2F').url).toBe('https://evil.example.net/');
    expect(dest('https://example.org/login?returnUrl=https%3A%2F%2Fevil.example.net%2F').url).toBe('https://evil.example.net/');
  });
  it('follows a destination written without its scheme', () => {
    expect(dest('https://example.org/r?url=//evil.example.net/a').url).toBe('https://evil.example.net/a');
  });
  it('judges the link by its real destination', () => {
    const r = check('https://www.google.com/amp/s/microsoft-login.pages.dev/');
    expect(r.host).toBe('microsoft-login.pages.dev');
    expect(ids(r.findings)).toContain('link-lookalike');
  });
});

describe('short links that can only lead to one service', () => {
  const run = (href: string) => check(href);
  it('does not call a Google Photos or Maps share link a shortener', () => {
    expect(ids(run('https://photos.app.goo.gl/AbCdEf123').findings)).toEqual(['link-file-share']);
    expect(ids(run('https://maps.app.goo.gl/AbCdEf123').findings)).toEqual([]);
  });
  it('still flags the general goo.gl shortener', () => {
    expect(ids(run('https://goo.gl/AbCdEf').findings)).toContain('link-shortener');
  });
});
