import { describe, expect, it } from 'vitest';
import { checkSender, lookalikeOf, parseAuthResults } from '../src/checks/sender';
import { verdict } from '../src/verdict';
import { ids, makeEmail } from './helpers';

const auth = (v: string) => `Received: x\r\nAuthentication-Results: mx.example.net; ${v}\r\nSubject: s\r\n`;

describe('parseAuthResults', () => {
  it('reads spf, dkim and dmarc results', () => {
    expect(parseAuthResults(auth('spf=pass; dkim=fail; dmarc=none'))).toMatchObject({
      spf: 'pass',
      dkim: 'fail',
      dmarc: 'none',
    });
  });
  it('unfolds continuation lines', () => {
    const h = 'Authentication-Results: mx.example.net; spf=pass;\r\n\tdkim=pass;\r\n dmarc=fail action=none\r\nSubject: s\r\n';
    expect(parseAuthResults(h)?.dmarc).toBe('fail');
  });
  it('returns null when the header is absent', () => {
    expect(parseAuthResults('Subject: s\r\n')).toBeNull();
  });
});

describe('lookalikeOf', () => {
  it('spots digit substitution', () => {
    expect(lookalikeOf('paypa1.com')).toBe('paypal');
  });
  it('spots rn for m', () => {
    expect(lookalikeOf('rnicrosoft.com')).toBe('microsoft');
  });
  it('spots a one-letter typo', () => {
    expect(lookalikeOf('microsft.com')).toBe('microsoft');
  });
  it('accepts the real brand domain', () => {
    expect(lookalikeOf('paypal.com')).toBeNull();
    expect(lookalikeOf('microsoft.com')).toBeNull();
  });
  it('ignores unrelated domains', () => {
    expect(lookalikeOf('example.com')).toBeNull();
    expect(lookalikeOf('apply.com')).toBeNull();
  });
});

describe('checkSender', () => {
  it('reports nothing for an authenticated ordinary sender', () => {
    expect(checkSender(makeEmail())).toEqual([]);
  });
  it('flags a DMARC failure as high', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass; dkim=pass; dmarc=fail') }));
    expect(f.find((x) => x.id === 'auth-dmarc-fail')?.severity).toBe('high');
  });
  it('flags an SPF failure as suspicious when DMARC did not pass', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=softfail; dkim=none; dmarc=none') }));
    expect(f.find((x) => x.id === 'auth-spf-fail')?.severity).toBe('suspicious');
  });
  it('does not flag an SPF failure when DMARC passed', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=fail; dkim=pass; dmarc=pass') }));
    expect(ids(f)).not.toContain('auth-spf-fail');
  });
  it('flags a DKIM failure as suspicious when DMARC did not pass', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass; dkim=fail; dmarc=none') }));
    expect(f.find((x) => x.id === 'auth-dkim-fail')?.severity).toBe('suspicious');
  });
  it('gives only an info note when headers are unavailable', () => {
    const f = checkSender(makeEmail({ headers: null }));
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ id: 'auth-unknown', severity: 'info' });
    expect(verdict(f)).toBe('no-problems');
  });
  it('gives only an info note when there is no Authentication-Results header', () => {
    const f = checkSender(makeEmail({ headers: 'Subject: s\r\n' }));
    expect(ids(f)).toEqual(['auth-unknown']);
  });
  it('flags a reply-to on a different domain', () => {
    const f = checkSender(makeEmail({ replyTo: ['alice@other-place.net'] }));
    expect(f.find((x) => x.id === 'replyto-mismatch')?.severity).toBe('suspicious');
  });
  it('accepts a reply-to on a subdomain of the sender domain', () => {
    const f = checkSender(makeEmail({ replyTo: ['help@support.example.com'] }));
    expect(ids(f)).not.toContain('replyto-mismatch');
  });
  it('notes a Return-Path on a different domain as info', () => {
    const headers = auth('spf=pass; dkim=pass; dmarc=pass') + 'Return-Path: <bounce@mailer.sendgrid.net>\r\n';
    const f = checkSender(makeEmail({ headers }));
    expect(f.find((x) => x.id === 'returnpath-mismatch')?.severity).toBe('info');
  });
  it('flags a display name that shows a different address', () => {
    const f = checkSender(makeEmail({ from: { name: 'ceo@bigcorp.com', address: 'x@example.com' } }));
    expect(f.find((x) => x.id === 'displayname-address')?.severity).toBe('suspicious');
  });
  it('flags a display name using a brand the domain does not belong to', () => {
    const f = checkSender(makeEmail({ from: { name: 'PayPal Support', address: 'x@example.com' } }));
    expect(f.find((x) => x.id === 'displayname-brand')?.severity).toBe('suspicious');
  });
  it('accepts a brand display name from the brand domain', () => {
    const f = checkSender(makeEmail({ from: { name: 'PayPal', address: 'noreply@paypal.com' } }));
    expect(ids(f)).not.toContain('displayname-brand');
    expect(ids(f)).not.toContain('lookalike-domain');
  });
  it('flags a lookalike sender domain as high and names the brand', () => {
    const f = checkSender(makeEmail({ from: { name: 'Security', address: 'security@paypa1.com' } }));
    const hit = f.find((x) => x.id === 'lookalike-domain');
    expect(hit?.severity).toBe('high');
    expect(hit?.reason).toContain('paypal');
  });
  it('flags rnicrosoft.com as a lookalike', () => {
    const f = checkSender(makeEmail({ from: { name: 'IT', address: 'x@rnicrosoft.com' } }));
    expect(ids(f)).toContain('lookalike-domain');
  });
  it('flags a punycode sender domain', () => {
    const f = checkSender(makeEmail({ from: { name: 'A', address: 'a@xn--pypal-4ve.com' } }));
    expect(f.find((x) => x.id === 'punycode-domain')?.severity).toBe('suspicious');
  });
});

describe('parseAuthResults details', () => {
  it('reads which domains the passing checks were for, in Microsoft\'s format', () => {
    const h =
      'Authentication-Results: spf=pass (sender IP is 198.51.100.4)\r\n smtp.mailfrom=bounce.mailer.example.net; dkim=pass (signature was verified)\r\n header.d=mailer.example.net;dkim=pass (signature was verified)\r\n header.d=example.com;dmarc=pass action=none header.from=example.com;compauth=pass reason=100\r\nSubject: s\r\n';
    expect(parseAuthResults(h)).toEqual({
      spf: 'pass',
      dkim: 'pass',
      dmarc: 'pass',
      spfDomain: 'bounce.mailer.example.net',
      dkimPassDomains: ['mailer.example.net', 'example.com'],
      compauth: 'pass',
    });
  });
  it('takes the domain from an address in smtp.mailfrom', () => {
    expect(parseAuthResults(auth('spf=pass smtp.mailfrom=bounce@mail.example.org; dkim=none; dmarc=none'))?.spfDomain).toBe('mail.example.org');
  });
});

describe('checkSender: was it really sent by the domain shown', () => {
  it('flags an email whose passing checks were all for a different domain', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass smtp.mailfrom=attacker.example.net; dkim=pass header.d=attacker.example.net; dmarc=none header.from=example.com') }));
    const hit = f.find((x) => x.id === 'auth-unaligned');
    expect(hit?.severity).toBe('suspicious');
    expect(hit?.reason).toContain('example.com');
    expect(hit?.reason).toContain('attacker.example.net');
  });
  it('flags an email with no passing check at all', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=none; dkim=none; dmarc=none') }));
    expect(ids(f)).toContain('auth-unaligned');
  });
  it('accepts a pass for a subdomain of the sender domain', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass smtp.mailfrom=bounce.example.com; dkim=none; dmarc=none') }));
    expect(ids(f)).not.toContain('auth-unaligned');
  });
  it('accepts when any one signature matches the sender domain', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass smtp.mailfrom=mailer.example.net; dkim=pass header.d=mailer.example.net; dkim=pass header.d=example.com; dmarc=none') }));
    expect(ids(f)).not.toContain('auth-unaligned');
  });
  it('notes, without raising the verdict, a domain with no anti-forgery policy', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass smtp.mailfrom=example.com; dkim=none; dmarc=none') }));
    expect(f.find((x) => x.id === 'auth-no-dmarc')?.severity).toBe('info');
    expect(verdict(f)).toBe('no-problems');
  });
  it('trusts a DMARC pass, including Microsoft\'s best-guess pass', () => {
    for (const dmarc of ['pass', 'bestguesspass']) {
      const f = checkSender(makeEmail({ headers: auth(`spf=pass smtp.mailfrom=other.example.net; dkim=none; dmarc=${dmarc}`) }));
      expect(ids(f).filter((id) => id.startsWith('auth-'))).toEqual([]);
    }
  });
  it('flags a Microsoft overall-authentication failure', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=pass smtp.mailfrom=example.com; dkim=none; dmarc=none; compauth=fail reason=001') }));
    expect(ids(f)).toContain('auth-unaligned');
  });
  it('does not pile a second finding on top of an outright failure', () => {
    const f = checkSender(makeEmail({ headers: auth('spf=fail smtp.mailfrom=x.example.net; dkim=none; dmarc=fail') }));
    expect(ids(f)).not.toContain('auth-unaligned');
  });
});
