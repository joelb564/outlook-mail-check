import type { Finding, Report } from './types';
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

function virusTotalLink(href: string): HTMLAnchorElement {
  const link = el('a', 'View on VirusTotal', 'vt-link');
  link.href = href;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  return link;
}

function findingItem(finding: Finding, showSubject: boolean): HTMLLIElement {
  const item = el('li', undefined, `finding finding-${finding.severity}`);
  if (showSubject && finding.subject) {
    item.append(el('strong', finding.subject), document.createTextNode(': '));
  }
  item.append(document.createTextNode(finding.reason));
  return item;
}

function section(root: HTMLElement, title: string): HTMLElement {
  const wrap = el('section');
  wrap.append(el('h2', title));
  root.append(wrap);
  return wrap;
}

export function renderLoading(root: HTMLElement): void {
  root.replaceChildren(el('p', 'Checking this email…', 'status'));
}

export function renderError(root: HTMLElement, message: string): void {
  root.replaceChildren(el('p', message, 'status status-error'));
}

export function renderReport(root: HTMLElement, report: Report): void {
  root.replaceChildren();

  root.append(el('div', VERDICT_TEXT[report.verdict], `verdict verdict-${report.verdict}`));
  const problems = report.findings.filter((f) => f.severity !== 'info').length;
  if (problems > 0) {
    root.append(el('p', `${problems} ${problems === 1 ? 'problem' : 'problems'} found`, 'summary'));
  }

  const sender = report.findings.filter((f) => f.area === 'sender');
  if (sender.length) {
    const list = el('ul');
    sender.forEach((f) => list.append(findingItem(f, false)));
    section(root, 'Sender').append(list);
  }

  const links = report.findings.filter((f) => f.area === 'links');
  if (links.length) {
    const list = el('ul');
    links.forEach((f) => list.append(findingItem(f, true)));
    section(root, 'Links').append(list);
  }

  const attachmentFindings = report.findings.filter((f) => f.area === 'attachment');
  const names = [...new Set([...attachmentFindings.map((f) => f.subject ?? ''), ...report.hashes.map((h) => h.name)])];
  if (names.length) {
    const wrap = section(root, 'Attachments');
    for (const name of names) {
      const block = el('div', undefined, 'attachment');
      block.append(el('h3', name));
      const own = attachmentFindings.filter((f) => (f.subject ?? '') === name);
      if (own.length) {
        const list = el('ul');
        own.forEach((f) => list.append(findingItem(f, false)));
        block.append(list);
      } else {
        block.append(el('p', 'No problems found in this file.', 'quiet'));
      }
      const hash = report.hashes.find((h) => h.name === name);
      if (hash) block.append(virusTotalLink(`https://www.virustotal.com/gui/file/${hash.sha256}`));
      wrap.append(block);
    }
  }

  if (report.notChecked.length) {
    const list = el('ul');
    for (const skipped of report.notChecked) {
      const item = el('li');
      item.append(el('strong', skipped.subject), document.createTextNode(`: ${skipped.reason}`));
      list.append(item);
    }
    section(root, 'Not checked').append(list);
  }

  if (report.domains.length) {
    const list = el('ul', undefined, 'domains');
    for (const domain of report.domains) {
      const item = el('li');
      item.append(
        el('span', domain),
        document.createTextNode(' '),
        virusTotalLink(`https://www.virustotal.com/gui/domain/${encodeURIComponent(domain)}`),
      );
      list.append(item);
    }
    section(root, 'Link domains').append(list);
  }

  root.append(el('p', 'This check cannot prove an email is harmless.', 'limit'));
}
