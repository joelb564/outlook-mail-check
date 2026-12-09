import type { EmailInput, Finding, LinkTarget } from '../types';
import { domainShownInText, hasPunycode, registrableDomain, resolveDestination } from '../domains';
import { lookalikeOf } from './sender';

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rebrand.ly', 'cutt.ly']);
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export interface Link {
  href: string;
  text: string;
}

/**
 * The web links in an HTML body. The body is parsed into a detached
 * document, which runs no scripts and loads no images, and is never
 * inserted into the page.
 */
export function extractLinks(bodyHtml: string): Link[] {
  const doc = new DOMParser().parseFromString(bodyHtml, 'text/html');
  const links: Link[] = [];
  for (const anchor of Array.from(doc.querySelectorAll('a[href]'))) {
    const raw = (anchor.getAttribute('href') ?? '').trim();
    if (!/^https?:\/\//i.test(raw)) continue;
    links.push({ href: raw, text: (anchor.textContent ?? '').trim() });
  }
  return links;
}

function isIpHost(host: string): boolean {
  return IPV4.test(host) || host.startsWith('[');
}

export const UNREADABLE_HOST = '(unreadable address)';

export interface UrlCheck {
  findings: Finding[];
  /** Registrable domain of the real destination; null for IPs and unparseable links. */
  domain: string | null;
  /** The real destination, with redirect wrappers removed. */
  url: string;
  host: string;
  via: string | null;
}

/** Findings for one link, judged by where it really ends up. */
export function checkUrl(href: string, text: string): UrlCheck {
  const resolved = resolveDestination(href);
  let url: URL;
  try {
    url = new URL(resolved.url);
  } catch {
    return { findings: [], domain: null, url: resolved.url, host: UNREADABLE_HOST, via: resolved.via };
  }
  const host = url.hostname.toLowerCase();
  const domain = isIpHost(host) ? null : registrableDomain(host);
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'links', subject: host, reason });

  // Suspicious, not high: newsletters routinely show one address and link through a tracking service.
  const shownDomain = domainShownInText(text);
  if (shownDomain && shownDomain !== domain) {
    add('link-text-mismatch', 'suspicious', `The link text shows ${shownDomain}, but it actually goes to ${host}.`);
  }
  if (url.username) {
    add('link-userinfo', 'high', `The link is written to look like it goes to ${url.username}, but it actually goes to ${host}.`);
  }
  const brand = domain ? lookalikeOf(domain) : null;
  if (brand) {
    add('link-lookalike', 'high', `The link goes to ${domain}, which imitates ${brand}.`);
  }
  if (isIpHost(host)) {
    add('link-ip', 'suspicious', 'The link goes to a numeric address instead of a named website.');
  }
  if (hasPunycode(host)) {
    add('link-punycode', 'suspicious', 'The link uses special characters that can make it look like a different website.');
  }
  if (domain && SHORTENERS.has(domain)) {
    add('link-shortener', 'suspicious', 'The link uses a shortening service that hides where it really goes.');
  }
  return { findings, domain, url: resolved.url, host, via: resolved.via };
}

export function checkLinks(email: EmailInput): { findings: Finding[]; domains: string[]; links: LinkTarget[] } {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const domains = new Set<string>();
  const links = new Map<string, LinkTarget>();
  for (const link of extractLinks(email.bodyHtml)) {
    const result = checkUrl(link.href, link.text);
    const listKey = `${result.url}|${link.text}`;
    if (!links.has(listKey)) {
      links.set(listKey, {
        text: link.text,
        url: result.url,
        host: result.host,
        ...(result.via ? { via: result.via } : {}),
      });
    }
    if (result.domain) domains.add(result.domain);
    for (const finding of result.findings) {
      const key = `${finding.id}|${finding.subject}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(finding);
    }
  }
  return { findings, domains: [...domains], links: [...links.values()] };
}
