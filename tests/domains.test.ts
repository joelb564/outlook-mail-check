import { describe, expect, it } from 'vitest';
import { registrableDomain, resolveDestination } from '../src/domains';

describe('registrableDomain', () => {
  it('reduces an address to its registrable domain', () => {
    expect(registrableDomain('a@mail.example.co.uk')).toBe('example.co.uk');
  });
  it('reduces a host to its registrable domain', () => {
    expect(registrableDomain('x.b.example.com')).toBe('example.com');
  });
  it('returns null for something that is not a host', () => {
    expect(registrableDomain('not a host')).toBeNull();
  });
});

describe('resolveDestination', () => {
  it('leaves an ordinary link alone', () => {
    expect(resolveDestination('https://example.org/a?b=1')).toEqual({ url: 'https://example.org/a?b=1', via: null });
  });
  it('sees through a Google redirect', () => {
    expect(resolveDestination('https://www.google.com/url?q=http://192.0.2.7/login&source=gmail&ust=1&sa=E')).toEqual({
      url: 'http://192.0.2.7/login',
      via: 'www.google.com',
    });
  });
  it('sees through a Safe Links wrapper', () => {
    expect(
      resolveDestination('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2Fa&data=x'),
    ).toEqual({ url: 'https://example.org/a', via: 'eur01.safelinks.protection.outlook.com' });
  });
  it('sees through nested wrappers and reports the outermost', () => {
    const inner = 'https://www.google.com/url?q=' + encodeURIComponent('https://evil.example.net/x');
    const outer = 'https://eur01.safelinks.protection.outlook.com/?url=' + encodeURIComponent(inner);
    expect(resolveDestination(outer)).toEqual({ url: 'https://evil.example.net/x', via: 'eur01.safelinks.protection.outlook.com' });
  });
  it('sees through a redirect parameter on any site', () => {
    expect(resolveDestination('https://shop.example.com/out?url=' + encodeURIComponent('https://evil.example.net/'))).toEqual({
      url: 'https://evil.example.net/',
      via: 'shop.example.com',
    });
  });
  it('ignores parameters that are not web addresses', () => {
    expect(resolveDestination('https://example.org/search?q=cats&url=notaurl').via).toBeNull();
  });
  it('stops after a few levels instead of looping', () => {
    let url = 'https://end.example.org/';
    for (let i = 0; i < 10; i++) url = `https://hop${i}.example.org/?url=${encodeURIComponent(url)}`;
    expect(() => resolveDestination(url)).not.toThrow();
  });
  it('returns unparseable input unchanged', () => {
    expect(resolveDestination('not a url')).toEqual({ url: 'not a url', via: null });
  });
});

describe('resolveDestination with tracking links', () => {
  const b64url = (text: string) => btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const mandrill = (real: string, hostInPath: string) =>
    `https://mandrillapp.com/track/click/30080988/${hostInPath}?p=` +
    b64url(JSON.stringify({ s: 'sig', v: 2, p: JSON.stringify({ u: 30080988, v: 2, url: real, id: 'abc' }) }));

  it('reads the full destination from a Mandrill tracking link', () => {
    expect(resolveDestination(mandrill('https://www.harrods.com/en-gb/orders?x=1', 'www.harrods.com'))).toEqual({
      url: 'https://www.harrods.com/en-gb/orders?x=1',
      via: 'mandrillapp.com',
    });
  });
  it('falls back to the site named in a Mandrill link when the details cannot be read', () => {
    expect(resolveDestination('https://mandrillapp.com/track/click/30080988/www.dpd.co.uk?p=garbage')).toEqual({
      url: 'https://www.dpd.co.uk/',
      via: 'mandrillapp.com',
    });
  });
  it('reads a destination that is base64-encoded in a parameter', () => {
    const link = `https://click.tracker.example.com/c?id=7&u=${b64url('https://evil.example.net/login')}`;
    expect(resolveDestination(link)).toEqual({ url: 'https://evil.example.net/login', via: 'click.tracker.example.com' });
  });
  it('reads a destination embedded in the path', () => {
    const link = 'https://abc.r.us-east-1.awstrack.me/L0/https:%2F%2Fwww.example.com%2Fa%3Fb%3D1/1/0100018f/sig';
    expect(resolveDestination(link)).toEqual({ url: 'https://www.example.com/a?b=1', via: 'abc.r.us-east-1.awstrack.me' });
  });
  it('does not treat ordinary paths or encoded-looking values as destinations', () => {
    expect(resolveDestination('https://example.org/track/click/123/page').via).toBeNull();
    expect(resolveDestination('https://example.org/a?token=aHR0cHM6Ly9').via).toBeNull();
    expect(resolveDestination(`https://example.org/a?session=${b64url('just some text here')}`).via).toBeNull();
  });
});
