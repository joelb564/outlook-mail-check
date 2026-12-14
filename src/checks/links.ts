import type { EmailInput, Finding, LinkTarget, NotChecked } from '../types';
import { domainShownInText, hasPunycode, registrableDomain, resolveDestination } from '../domains';
import { DANGEROUS_EXT, extensionOf, UNINSPECTED_ARCHIVE_EXT } from './filetype';
import { FILE_LIKE_ENDINGS, freeHostOf, isShareService, SHORTENERS, SINGLE_SERVICE_SHORT_HOSTS } from './hosts';
import { brandNamedIn, isBrandDomain, lookalikeOf } from './sender';

/** Endings that are dangerous as a file but ordinary at the end of a web address. */
const WEB_ORDINARY_EXT = new Set(['com', 'js', 'pl', 'py', 'pyw', 'pyz', 'rb', 'sh', 'bash', 'vb', 'ws', 'application', 'website', 'theme', 'command', 'workflow']);
const MACRO_DOCUMENT_EXT = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'ppsm', 'xlam', 'ppam']);

/** The file a link would download, judged by the ending of its address. */
function downloadFinding(url: URL): { severity: Finding['severity']; reason: string } | null {
  let last = url.pathname.slice(url.pathname.lastIndexOf('/') + 1);
  try {
    last = decodeURIComponent(last);
  } catch {
    // Keep the raw text.
  }
  const ext = extensionOf(last);
  if (!ext) return null;
  if (MACRO_DOCUMENT_EXT.has(ext)) {
    return { severity: 'suspicious', reason: `The link downloads an Office file that can carry macros (.${ext}). The file was not checked.` };
  }
  if (DANGEROUS_EXT.has(ext) && !WEB_ORDINARY_EXT.has(ext)) {
    return { severity: 'high', reason: `The link downloads a file ending in .${ext}, a kind that can run programs or commands on your computer.` };
  }
  if (ext === 'zip' || UNINSPECTED_ARCHIVE_EXT.has(ext)) {
    return { severity: 'suspicious', reason: `The link downloads an archive (.${ext}). What is inside it was not checked.` };
  }
  return null;
}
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

/** True when the link text is itself a redirecting address that ends up at the same site as the link. */
function textLeadsTo(text: string, domain: string | null): boolean {
  const shown = text.trim();
  if (!domain || !/^https?:\/\/\S+$/i.test(shown)) return false;
  try {
    return registrableDomain(new URL(resolveDestination(shown).url).hostname.toLowerCase()) === domain;
  } catch {
    return false;
  }
}

/** Findings for one link, judged by where it really ends up. */
/** The file name a link shows as its text, such as "invoice.pdf", or null when the text is anything else. */
export function fileNameShown(text: string): string | null {
  const shown = text.trim();
  if (!/^[^\\/:*?"<>|\n]{1,150}\.[A-Za-z0-9]{1,8}$/.test(shown)) return null;
  return domainShownInText(shown) ? null : shown;
}

/** What to say about a file that is stored on a sharing service instead of being attached. */
export const NOT_ATTACHED = (service: string) => `Not attached. It is stored on ${service}, so Mail Check could not look inside it.`;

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
  if (shownDomain && shownDomain !== domain && !textLeadsTo(text, domain)) {
    add('link-text-mismatch', 'suspicious', `The link text shows ${shownDomain}, but it actually goes to ${host}.`);
  }
  if (url.username) {
    add('link-userinfo', 'high', `The link is written to look like it goes to ${url.username}, but it actually goes to ${host}.`);
  }
  const brand = domain ? lookalikeOf(domain) : null;
  const freeHost = freeHostOf(host);
  const labelsBefore = (end: string) => (host.endsWith(`.${end}`) ? host.slice(0, -end.length - 1).split('.') : []);
  if (brand) {
    add('link-lookalike', 'high', `The link goes to ${domain}, which imitates ${brand}.`);
  } else if (freeHost) {
    const named = brandNamedIn(freeHost.chosen.split('.'));
    if (named) {
      add('link-lookalike', 'high', `The link uses the name ${named}, but it is a page on ${freeHost.service}, a service where anyone can publish a page.`);
    }
  } else if (domain) {
    const named = brandNamedIn(labelsBefore(domain));
    if (named && !isBrandDomain(domain, named)) {
      add('link-brand-subdomain', 'suspicious', `The address starts with ${named} to look familiar, but the site is really ${domain}.`);
    }
  }
  if (freeHost) {
    add(
      'link-free-hosting',
      freeHost.kind === 'open' ? 'suspicious' : 'info',
      freeHost.kind === 'open'
        ? `The link goes to a page on ${freeHost.service}, a service where anyone can publish a page within minutes. It is not a company's own website.`
        : `The link goes to a page made with a free website builder (${freeHost.service}).`,
    );
  }
  if (isShareService(host, domain)) {
    const service = domain ?? host;
    const fileName = fileNameShown(text);
    add(
      'link-file-share',
      'info',
      fileName
        ? `"${fileName}" is not attached. It is a link to a file-sharing service (${service}), and whatever is stored there was not checked.`
        : `The link opens a file-sharing or form service (${service}). Whatever is stored there was not checked.`,
    );
  }
  const fileEnding = FILE_LIKE_ENDINGS.find((ending) => host.endsWith(`.${ending}`));
  if (fileEnding) {
    add('link-file-tld', 'suspicious', `The website's name ends in .${fileEnding}, which makes it look like a file name instead of a website.`);
  }
  const download = downloadFinding(url);
  if (download) add('link-download', download.severity, download.reason);
  if (isIpHost(host)) {
    add('link-ip', 'suspicious', 'The link goes to a numeric address instead of a named website.');
  }
  if (hasPunycode(host)) {
    add('link-punycode', 'suspicious', 'The link uses special characters that can make it look like a different website.');
  }
  if (!SINGLE_SERVICE_SHORT_HOSTS.has(host) && (SHORTENERS.has(host) || (domain && SHORTENERS.has(domain)))) {
    add('link-shortener', 'suspicious', 'The link uses a shortening service that hides where it really goes.');
  }
  return { findings, domain, url: resolved.url, host, via: resolved.via };
}

export function checkLinks(email: EmailInput): { findings: Finding[]; domains: string[]; links: LinkTarget[]; notChecked: NotChecked[] } {
  const shared = new Map<string, NotChecked>();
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
    // The panel never downloads anything, so what a sharing link holds goes unchecked. Say so.
    if (result.findings.some((f) => f.id === 'link-file-share') && !shared.has(result.url)) {
      const service = result.domain ?? result.host;
      const fileName = fileNameShown(link.text === PLAIN_TEXT_LABEL ? '' : link.text);
      shared.set(
        result.url,
        fileName
          ? { subject: fileName, reason: NOT_ATTACHED(service) }
          : { subject: `Link to ${service}`, reason: 'Whatever is stored there was not checked.' },
      );
    }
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

  return { findings, domains: [...domains], links: [...links.values()], notChecked: [...shared.values()] };
}
