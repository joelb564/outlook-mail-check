import type { EmailInput, Finding, LinkTarget } from '../types';
import { domainShownInText, hasPunycode, registrableDomain, resolveDestination } from '../domains';
import { lookalikeOf } from './sender';

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rebrand.ly', 'cutt.ly']);
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export interface Link {
  href: string;
  text: string;
}

export interface BodyScan {
  /** Ordinary web links: anchors, image-map areas, form targets and addresses written as plain text. */
  links: Link[];
  /** Links that use something other than a web address, such as file: or search-ms:. */
  special: { scheme: string; href: string; text: string }[];
  hasForm: boolean;
  /** Visible text, for wording checks. */
  text: string;
}

export const PLAIN_TEXT_LABEL = '(written as plain text)';
export const SPECIAL_HOST = '(not a web address)';

/** Link types that are normal in email and need no comment. */
const QUIET_SCHEMES = new Set(['mailto', 'tel', 'sms', 'cid']);
/** Link types that make the computer open a file, run a tool, or execute code. */
const ACTIVE_SCHEMES = /^(file|javascript|vbscript|data|jar|mhtml|smb|search-ms|search|ms-[a-z0-9-]+)$/;
const URL_IN_TEXT = /https?:\/\/[^\s<>"')\]]+/gi;

/**
 * Everything link-like in an HTML body. The body is parsed into a detached
 * document, which runs no scripts and loads no images, and is never
 * inserted into the page.
 */
export function scanBody(bodyHtml: string): BodyScan {
  const doc = new DOMParser().parseFromString(bodyHtml, 'text/html');
  const links: Link[] = [];
  const special: BodyScan['special'] = [];

  const consider = (raw: string, text: string) => {
    const href = raw.trim();
    if (/^https?:\/\//i.test(href)) {
      links.push({ href, text });
      return;
    }
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(href)?.[1].toLowerCase();
    if (scheme && !QUIET_SCHEMES.has(scheme)) special.push({ scheme, href, text });
  };

  for (const element of Array.from(doc.querySelectorAll('a[href], area[href]'))) {
    consider(element.getAttribute('href') ?? '', (element.textContent ?? '').trim());
  }
  const forms = Array.from(doc.querySelectorAll('form'));
  for (const form of forms) {
    const action = form.getAttribute('action');
    if (action) consider(action, '(form in the email)');
  }

  // Addresses written out as text, outside any link.
  for (const anchor of Array.from(doc.querySelectorAll('a, script, style'))) anchor.remove();
  const text = doc.body?.textContent ?? '';
  for (const match of text.matchAll(URL_IN_TEXT)) {
    links.push({ href: match[0].replace(/[.,;:!?]+$/, ''), text: PLAIN_TEXT_LABEL });
  }

  return { links, special, hasForm: forms.length > 0, text };
}

/** The ordinary web links in an HTML body. */
export function extractLinks(bodyHtml: string): Link[] {
  return scanBody(bodyHtml).links.filter((link) => link.text !== PLAIN_TEXT_LABEL);
}

/** Wording that tells the reader to run something themselves ("ClickFix" lures). */
const RUN_COMMAND = [
  /\bwin(dows)?\s*(key)?\s*\+\s*r\b/i,
  /\b(powershell|pwsh)(\.exe)?\s+-\w/i,
  /\b(mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin)(\.exe)?\s+\S*[\\/:.-]/i,
  /\bcmd(\.exe)?\s+\/[ck]\b/i,
  /\b(invoke-webrequest|invoke-expression|invoke-restmethod)\b/i,
  /\|\s*(iex|sh|bash|zsh)\b/i,
];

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
  const addFinding = (finding: Finding) => {
    const key = `${finding.id}|${finding.subject}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(finding);
  };

  const body = scanBody(email.bodyHtml);
  const anchorTargets = new Set<string>();
  for (const link of body.links) {
    const result = checkUrl(link.href, link.text === PLAIN_TEXT_LABEL ? '' : link.text);
    // An address typed out in the text is only worth listing if no real link already goes there.
    if (link.text === PLAIN_TEXT_LABEL && anchorTargets.has(result.url)) continue;
    anchorTargets.add(result.url);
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
    result.findings.forEach(addFinding);
  }

  for (const link of body.special) {
    const active = ACTIVE_SCHEMES.test(link.scheme);
    addFinding({
      id: 'link-scheme',
      severity: active ? 'high' : 'suspicious',
      area: 'links',
      subject: link.scheme,
      reason: active
        ? `A link uses "${link.scheme}:", which makes your computer open a file or run something instead of visiting a website.`
        : `A link uses the unusual type "${link.scheme}:" instead of a normal web address.`,
    });
    const listKey = `${link.href}|${link.text}`;
    if (!links.has(listKey)) links.set(listKey, { text: link.text, url: link.href, host: SPECIAL_HOST });
  }

  if (body.hasForm) {
    addFinding({
      id: 'body-form',
      severity: 'suspicious',
      area: 'links',
      reason: 'The email contains a form to fill in, which genuine senders almost never do.',
    });
  }
  if (RUN_COMMAND.some((pattern) => pattern.test(body.text))) {
    addFinding({
      id: 'body-command',
      severity: 'high',
      area: 'links',
      reason: 'The email tells you to run a command on your computer. Genuine senders do not ask this.',
    });
  }

  return { findings, domains: [...domains], links: [...links.values()] };
}
