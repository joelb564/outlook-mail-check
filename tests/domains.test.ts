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
