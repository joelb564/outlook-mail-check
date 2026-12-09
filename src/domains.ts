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

/** Query parameters that redirect services commonly carry the real destination in. */
const REDIRECT_PARAMS = ['url', 'q', 'u', 'target', 'dest', 'destination', 'redirect', 'redirect_url', 'redirect_uri', 'link', 'to', 'r', 'goto', 'next', 'continue'];
const MAX_REDIRECT_DEPTH = 5;

/**
 * Where a link really ends up. Many links pass through a redirect that
 * carries the true address in a parameter: Microsoft Safe Links, Google's
 * link wrapper, mail-tracking services, and open redirects that attackers
 * use to borrow a trusted site's name. Returns the innermost address and,
 * if there was a redirect, the host of the outermost one.
 */
export function resolveDestination(url: string): { url: string; via: string | null } {
  let current = url;
  let via: string | null = null;
  for (let depth = 0; depth < MAX_REDIRECT_DEPTH; depth++) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      break;
    }
    let next: string | null = null;
    for (const name of REDIRECT_PARAMS) {
      const value = parsed.searchParams.get(name);
      if (value && /^https?:\/\//i.test(value) && URL.canParse(value)) {
        next = value;
        break;
      }
    }
    if (!next) break;
    via ??= parsed.hostname.toLowerCase();
    current = next;
  }
  return { url: current, via };
}
