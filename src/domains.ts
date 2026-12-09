import { getDomain, parse } from 'tldts';

/**
 * The registrable domain of a host or an email address
 * ("a@mail.example.co.uk" -> "example.co.uk"), or null if there is none.
 */
export function registrableDomain(hostOrAddress: string): string | null {
  const value = hostOrAddress.trim().toLowerCase();
  if (!value || /\s/.test(value)) return null;
  const host = value.includes('@') ? value.slice(value.lastIndexOf('@') + 1) : value;
  return getDomain(host) ?? null;
}

/** True if any label of the host is punycode-encoded. */
export function hasPunycode(host: string): boolean {
  return host.toLowerCase().split('.').some((label) => label.startsWith('xn--'));
}

/**
 * Microsoft 365 rewrites links to pass through its Safe Links service.
 * Returns the real destination of such a link, or the input unchanged.
 */
export function unwrapSafeLink(url: string): string {
  try {
    const parsed = new URL(url);
    if (parsed.hostname.toLowerCase().endsWith('safelinks.protection.outlook.com')) {
      const real = parsed.searchParams.get('url');
      if (real && /^https?:\/\//i.test(real)) return real;
    }
  } catch {
    // Not a parseable URL; leave it for the caller to handle.
  }
  return url;
}

/**
 * The registrable domain named in a piece of visible text, or null. Only
 * real internet domain endings count, so "Invoice.pdf" or "v2.0" in link
 * text is not mistaken for a website.
 */
export function domainShownInText(text: string): string | null {
  const match = /^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]|$)/i.exec(text.trim());
  if (!match) return null;
  const parsed = parse(match[1].toLowerCase());
  return parsed.isIcann && parsed.domain ? parsed.domain : null;
}
