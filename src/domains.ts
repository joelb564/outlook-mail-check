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

/** Text that is only a name ending in a file type that also happens to be a domain ending. */
const FILE_NAME_TEXT = /^[\w.-]+\.(zip|mov|sh|py|pl|pm|rs|md|app|ps|so)$/i;

/**
 * The registrable domain named in a piece of visible text, or null. Only
 * real internet domain endings count, so "Invoice.pdf" or "v2.0" in link
 * text is not mistaken for a website.
 */
export function domainShownInText(text: string): string | null {
  // A bare file name such as "tool-2.1.0.zip" or "install.sh" is not a website, though its ending is also a domain ending.
  if (FILE_NAME_TEXT.test(text.trim()) && !/^www\./i.test(text.trim())) return null;
  const match = /^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]|$)/i.exec(text.trim());
  if (!match) return null;
  const parsed = parse(match[1].toLowerCase());
  return parsed.isIcann && parsed.domain ? parsed.domain : null;
}

/** Query parameters that redirect services commonly carry the real destination in. Compared in lower case. */
const REDIRECT_PARAMS = new Set([
  'url', 'q', 'u', 'target', 'dest', 'destination', 'redirect', 'redirect_url', 'redirect_uri', 'redirect_to',
  'redir', 'link', 'to', 'r', 'goto', 'next', 'continue', 'adurl', 'ds_dest_url', 'dest_url', 'return',
  'returnurl', 'return_url', 'return_to', 'rurl', 'targeturl', 'target_url', 'forward', 'out', 'location',
]);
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

const HOST_AND_REST = '([a-z0-9-]+(?:\\.[a-z0-9-]+)+)(/.*)?';
const GOOGLE_AMP = new RegExp(`^/amp/(s/)?${HOST_AND_REST}$`, 'i');
const AMP_CACHE = new RegExp(`^/[a-z]+/(s/)?${HOST_AND_REST}$`, 'i');

/**
 * Well-known sites that pass a visitor on to an address written in the link
 * itself. Attackers use them so the link appears to go to the trusted site.
 */
function trustedSiteRedirect(link: URL): string | null {
  const host = link.hostname.toLowerCase();
  const amp = /(^|\.)google\.[a-z.]{2,6}$/.test(host)
    ? GOOGLE_AMP.exec(link.pathname)
    : host.endsWith('.cdn.ampproject.org')
      ? AMP_CACHE.exec(link.pathname)
      : null;
  if (amp) {
    const built = `${amp[1] ? 'https' : 'http'}://${amp[2]}${amp[3] ?? '/'}${link.search}`;
    if (isWebAddress(built)) return built;
  }
  if (/(^|\.)bing\.com$/.test(host) && link.pathname.startsWith('/ck/')) {
    const packed = link.searchParams.get('u');
    const decoded = packed?.startsWith('a1') ? decodeBase64Url(packed.slice(2)) : null;
    if (isWebAddress(decoded)) return decoded;
  }
  return null;
}

/** The real destination a redirect or tracking link carries inside itself, or null. */
function embeddedDestination(link: URL): string | null {
  const mandrill = mandrillDestination(link);
  if (mandrill) return mandrill;

  const trusted = trustedSiteRedirect(link);
  if (trusted) return trusted;

  for (const [name, raw] of link.searchParams) {
    if (!REDIRECT_PARAMS.has(name.toLowerCase())) continue;
    // "//site/path" means "the same kind of address as this one".
    const value = raw.startsWith('//') ? `https:${raw}` : raw;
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
