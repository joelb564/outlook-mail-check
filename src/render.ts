import type { Finding, LinkTarget, Report, Severity, Verdict } from './types';
import { VERDICT_TEXT } from './verdict';

/**
 * Everything here reaches the page through textContent. Names, domains and
 * reasons come from the email and must never be interpreted as markup.
 */
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string,
  className?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Outline drawings, fixed in this file. Nothing is loaded and nothing from the email goes into them. */
const ICONS = {
  'high-risk': ['M12 3 2.5 20h19L12 3Z', 'M12 10v4.5', 'M12 17.2v.3'],
  suspicious: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z', 'M12 7.5v5.5', 'M12 16.2v.3'],
  'no-problems': ['M12 3 4.5 6v5.5c0 4.6 3.1 8 7.5 9.5 4.4-1.5 7.5-4.9 7.5-9.5V6L12 3Z', 'M12 8v5', 'M12 16v.3'],
  file: ['M7 3h7l4 4v14H7V3Z', 'M14 3v4h4'],
} as const;

function icon(name: keyof typeof ICONS): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of ICONS[name]) {
    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', d);
    svg.append(path);
  }
  return svg;
}

const ADVICE: Record<Verdict, string> = {
  'high-risk': 'Do not open the attachments or follow the links. If you were not expecting this email, delete it or report it.',
  suspicious: 'Be careful. Read the points below before opening anything, and if in doubt check with the sender another way.',
  'no-problems': 'Nothing was flagged. Still take care with anything you were not expecting.',
};

const TAG_TEXT: Record<Severity, string> = { high: 'High', suspicious: 'Suspicious', info: 'Note' };
const RANK: Record<Severity, number> = { high: 0, suspicious: 1, info: 2 };

const tag = (severity: Severity) => el('span', TAG_TEXT[severity], `tag tag-${severity}`);
const worst = (findings: Finding[]): Severity | null =>
  findings.reduce<Severity | null>((acc, f) => (acc === null || RANK[f.severity] < RANK[acc] ? f.severity : acc), null);
const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

function virusTotalLink(href: string, text = 'View on VirusTotal'): HTMLAnchorElement {
  const link = el('a', text, 'vt-link');
  link.href = href;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  return link;
}

function findingItem(finding: Finding, showSubject: boolean): HTMLLIElement {
  const item = el('li', undefined, `finding finding-${finding.severity}`);
  const body = el('div', undefined, 'finding-body');
  if (showSubject && finding.subject) body.append(el('strong', finding.subject, 'finding-subject'));
  body.append(el('span', finding.reason, 'finding-reason'));
  item.append(tag(finding.severity), body);
  return item;
}

function findingList(findings: Finding[], showSubject: boolean): HTMLUListElement {
  const list = el('ul', undefined, 'findings');
  findings.forEach((f) => list.append(findingItem(f, showSubject)));
  return list;
}

/** A titled card. `counted` are the findings whose problems are totalled beside the title. */
function section(root: HTMLElement, title: string, counted: Finding[] = []): HTMLElement {
  const wrap = el('section', undefined, 'card');
  const head = el('div', undefined, 'card-head');
  head.append(el('h2', title));
  const problems = counted.filter((f) => f.severity !== 'info');
  if (problems.length) head.append(el('span', String(problems.length), `count count-${worst(problems)}`));
  wrap.append(head);
  root.append(wrap);
  return wrap;
}

const MAX_LINKS_SHOWN = 100;
const MAX_URL_LENGTH = 200;
/** With more sites than this, the ordinary ones start folded so the list stays short. */
const MAX_SITES_OPEN = 6;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Every link's real destination, grouped by site, as plain text. Nothing
 * here is clickable, so the reader can inspect a link without hovering
 * over it in the email and risking a click.
 */
function renderLinkTargets(wrap: HTMLElement, links: LinkTarget[], findings: Finding[]): void {
  wrap.append(el('p', 'Shown as text only. Nothing here opens the link.', 'quiet'));
  const shown = links.slice(0, MAX_LINKS_SHOWN);
  const bySite = new Map<string, LinkTarget[]>();
  for (const link of shown) {
    bySite.set(link.host, [...(bySite.get(link.host) ?? []), link]);
  }
  const flagged = (host: string) => worst(findings.filter((f) => f.subject === host && f.severity !== 'info'));
  // Sites with a problem first; otherwise the order they appear in the email.
  const sites = [...bySite].map(([host, group]) => ({ host, group, level: flagged(host) }));
  sites.sort((a, b) => (a.level ? RANK[a.level] : 3) - (b.level ? RANK[b.level] : 3));

  for (const { host, group, level } of sites) {
    const site = el('details', undefined, `link-site${level ? ` link-site-${level}` : ''}`);
    site.open = level !== null || sites.length <= MAX_SITES_OPEN;
    const summary = el('summary');
    summary.append(el('h3', host));
    if (level) summary.append(tag(level));
    summary.append(el('span', plural(group.length, 'link'), 'site-count'));
    site.append(summary);

    const list = el('ul', undefined, 'link-list');
    for (const link of group) {
      const item = el('li', undefined, 'link-target');
      const url = link.url.length > MAX_URL_LENGTH ? `${link.url.slice(0, MAX_URL_LENGTH)}…` : link.url;
      item.append(el('span', link.text || '(image or button)', 'link-text'));
      if (url) item.append(el('span', url, 'link-url'));
      if (link.via) item.append(el('span', `via ${link.via}`, 'link-via'));
      list.append(item);
    }
    site.append(list);
    const isSite = group.some((link) => link.url !== '');
    if (isSite && host.includes('.') && !host.startsWith('(')) {
      const kind = IPV4.test(host) ? 'ip-address' : 'domain';
      site.append(virusTotalLink(`https://www.virustotal.com/gui/${kind}/${encodeURIComponent(host)}`, 'Look up this site on VirusTotal'));
    }
    wrap.append(site);
  }
  if (links.length > MAX_LINKS_SHOWN) {
    wrap.append(el('p', `and ${links.length - MAX_LINKS_SHOWN} more links`, 'quiet'));
  }
}

export function renderLoading(root: HTMLElement): void {
  const status = el('div', undefined, 'status status-loading');
  status.append(el('span', undefined, 'spinner'), el('span', 'Checking this email…'));
  root.replaceChildren(status);
}

export function renderError(root: HTMLElement, message: string): void {
  root.replaceChildren(el('p', message, 'status status-error'));
}

export function renderReport(root: HTMLElement, report: Report): void {
  root.replaceChildren();

  const card = el('div', undefined, `verdict-card verdict-card-${report.verdict}`);
  const mark = el('div', undefined, 'verdict-icon');
  mark.append(icon(report.verdict));
  const body = el('div', undefined, 'verdict-body');
  body.append(el('div', VERDICT_TEXT[report.verdict], `verdict verdict-${report.verdict}`));
  const problems = report.findings.filter((f) => f.severity !== 'info').length;
  if (problems > 0) body.append(el('p', `${plural(problems, 'problem')} found`, 'summary'));
  body.append(el('p', ADVICE[report.verdict], 'advice'));
  card.append(mark, body);
  root.append(card);

  const chips = [
    report.links.length ? plural(report.links.length, 'link') : '',
    report.hashes.length ? plural(report.hashes.length, 'attachment') : '',
    report.notChecked.length ? `${report.notChecked.length} not checked` : '',
  ].filter(Boolean);
  if (chips.length) {
    const stats = el('div', undefined, 'stats');
    chips.forEach((text) => stats.append(el('span', text, 'chip')));
    root.append(stats);
  }

  const sender = report.findings.filter((f) => f.area === 'sender');
  if (sender.length) section(root, 'Sender', sender).append(findingList(sender, false));

  const links = report.findings.filter((f) => f.area === 'links');
  if (links.length) section(root, 'Links', links).append(findingList(links, true));

  const attachmentFindings = report.findings.filter((f) => f.area === 'attachment');
  const names = [...new Set([...attachmentFindings.map((f) => f.subject ?? ''), ...report.hashes.map((h) => h.name)])];
  if (names.length) {
    const wrap = section(root, 'Attachments', attachmentFindings);
    for (const name of names) {
      const own = attachmentFindings.filter((f) => (f.subject ?? '') === name);
      // Problems in files inside an archive count against the archive too.
      const inside = attachmentFindings.filter((f) => f.severity !== 'info' && (f.subject ?? '').endsWith(`(inside ${name})`));
      const level = worst([...own.filter((f) => f.severity !== 'info'), ...inside]);
      const block = el('div', undefined, `attachment${level ? ` attachment-${level}` : ''}`);
      const title = el('div', undefined, 'attachment-head');
      title.append(icon('file'), el('h3', name));
      block.append(title);
      if (own.length) block.append(findingList(own, false));
      else block.append(el('p', inside.length ? 'Problems were found in files inside it.' : 'No problems found in this file.', 'quiet'));
      const hash = report.hashes.find((h) => h.name === name);
      if (hash) block.append(virusTotalLink(`https://www.virustotal.com/gui/file/${hash.sha256}`));
      wrap.append(block);
    }
  }

  if (report.notChecked.length) {
    const list = el('ul', undefined, 'skipped');
    for (const skipped of report.notChecked) {
      const item = el('li');
      item.append(el('strong', skipped.subject), document.createTextNode(`: ${skipped.reason}`));
      list.append(item);
    }
    section(root, 'Not checked').append(list);
  }

  if (report.links.length) {
    renderLinkTargets(section(root, 'Where the links go'), report.links, links);
  }

  root.append(el('p', 'This check cannot prove an email is harmless.', 'limit'));
}
