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

function isWebAddress(value: string | null | undefined): value is string {
  return !!value && /^https?:\/\//i.test(value) && URL.canParse(value);
}

function decodeBase64Url(value: string): string | null {
  try {
    const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
    return atob(padded);
  } catch {
    return null;
  }
}

/** Mandrill (Mailchimp) tracking links name the site in the path and carry the full address in "p". */
function mandrillDestination(link: URL): string | null {
  if (!/(^|\.)mandrillapp\.com$/i.test(link.hostname)) return null;
  const site = /^\/track\/click\/[^/]+\/([^/]+)$/.exec(link.pathname)?.[1];
  if (!site) return null;
  try {
    const outer = JSON.parse(decodeBase64Url(link.searchParams.get('p') ?? '') ?? '');
    const full = JSON.parse(outer.p).url;
    if (isWebAddress(full)) return full;
  } catch {
    // Fall through to the site named in the path.
  }
  const fallback = `https://${site}/`;
  return /^[a-z0-9.-]+\.[a-z0-9-]+$/i.test(site) && URL.canParse(fallback) ? fallback : null;
}

/** The real destination a redirect or tracking link carries inside itself, or null. */
function embeddedDestination(link: URL): string | null {
  const mandrill = mandrillDestination(link);
  if (mandrill) return mandrill;

  for (const name of REDIRECT_PARAMS) {
    const value = link.searchParams.get(name);
    if (isWebAddress(value)) return value;
  }
  // A base64-encoded address in any parameter ("aHR0c" is how "http" encodes).
  for (const value of link.searchParams.values()) {
    if (!value.startsWith('aHR0c')) continue;
    const decoded = decodeBase64Url(value);
    if (isWebAddress(decoded)) return decoded;
  }
  // A whole address as one path segment, as Amazon's mail tracking does.
  for (const segment of link.pathname.split('/')) {
    if (!/^https?:/i.test(segment)) continue;
    try {
      const decoded = decodeURIComponent(segment);
      if (isWebAddress(decoded)) return decoded;
    } catch {
      // Not valid encoding; ignore.
    }
  }
  return null;
}

/**
 * Where a link really ends up. Many links pass through a redirect that
 * carries the true address in a parameter: Microsoft Safe Links, Google's
 * link wrapper, mail-tracking services, and open redirects that attackers
 * use to borrow a trusted site's name. Some trackers hide it in the path or
 * encode it instead. Returns the innermost address and,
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
    const next = embeddedDestination(parsed);
    if (!next) break;
    via ??= parsed.hostname.toLowerCase();
    current = next;
  }
  return { url: current, via };
}
