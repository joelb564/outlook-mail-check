import { describe, expect, it } from 'vitest';
import { registrableDomain } from '../src/domains';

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
