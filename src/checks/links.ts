import type { EmailInput, Finding } from '../types';
import { hasPunycode, registrableDomain, unwrapSafeLink } from '../domains';
import { lookalikeOf } from './sender';

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rebrand.ly', 'cutt.ly']);
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const DOMAIN_IN_TEXT = /^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]|$)/i;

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
    links.push({ href: unwrapSafeLink(raw), text: (anchor.textContent ?? '').trim() });
  }
  return links;
}

function isIpHost(host: string): boolean {
  return IPV4.test(host) || host.startsWith('[');
}

/** Findings for one link, and the registrable domain it points at (null for IPs and unparseable links). */
export function checkUrl(href: string, text: string): { findings: Finding[]; domain: string | null } {
  let url: URL;
  try {
    url = new URL(unwrapSafeLink(href));
  } catch {
    return { findings: [], domain: null };
  }
  const host = url.hostname.toLowerCase();
  const domain = isIpHost(host) ? null : registrableDomain(host);
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'links', subject: host, reason });

  const shown = DOMAIN_IN_TEXT.exec(text.trim())?.[1];
  const shownDomain = shown ? registrableDomain(shown) : null;
  if (shownDomain && shownDomain !== domain) {
    add('link-text-mismatch', 'high', `The link text shows ${shownDomain}, but it actually goes to ${host}.`);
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
  return { findings, domain };
}

export function checkLinks(email: EmailInput): { findings: Finding[]; domains: string[] } {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const domains = new Set<string>();
  for (const link of extractLinks(email.bodyHtml)) {
    const result = checkUrl(link.href, link.text);
    if (result.domain) domains.add(result.domain);
    for (const finding of result.findings) {
      const key = `${finding.id}|${finding.subject}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(finding);
    }
  }
  return { findings, domains: [...domains] };
}
