import type { Verdict } from '../types';
import type { ActivityReading, Health, OpenOutcome } from './client';
import type { DefenderResult, LookupResult } from './protocol';

export const HELPER_DOWNLOAD_URL = 'https://github.com/joelb564/outlook-mail-check/releases/latest';

export interface FileRow {
  name: string;
  /** Null until the helper has taken the file. */
  sha256: string | null;
  /** Null while the scan is running. */
  defender: DefenderResult | null;
  opened: OpenOutcome | null;
  /** The latest reading of the sandbox's log, once the file has been opened there. */
  activity?: ActivityReading | null;
}
export type HelperState =
  | { phase: 'connecting' }
  | { phase: 'unreachable' }
  | { phase: 'waiting'; health: Health }
  | { phase: 'ready'; health: Health; verdict: Verdict; files: FileRow[]; working: boolean; lookupsConfigured: boolean; lookups: LookupResult[] };

export interface HelperActions {
  retry(): void;
  openSafely(sha256: string, name: string): void;
}

/** Every string goes in with textContent, so nothing from an email can become markup. */
function el<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', className = ''): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const DEFENDER_TEXT: Record<DefenderResult['status'], string> = {
  clean: 'Microsoft Defender: nothing found',
  threat: 'Microsoft Defender: threat found',
  unavailable: 'Microsoft Defender: not available on this PC',
  error: 'Microsoft Defender: the scan failed',
};

const OPEN_TEXT: Record<OpenOutcome, string> = {
  started: 'Windows Sandbox is starting. It takes 10 to 20 seconds. The file opens inside it, with no internet and no access to this PC. What happens in there is logged and shown here.',
  'already-open': 'Close the sandbox that is already open, then try again. Windows allows one at a time.',
  'not-enabled': 'Windows Sandbox is not turned on.',
  missing: 'The helper no longer has this file. Run the scan again.',
  error: 'The helper could not start Windows Sandbox.',
};

/** Kept in step with the helper's own lists (Sandbox.cs). */
const BROWSER_TYPES = new Set(['pdf', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'txt', 'htm', 'html']);
const DOCUMENT_TYPES = new Set([
  'doc', 'docx', 'docm', 'dot', 'dotx', 'dotm', 'rtf', 'odt', 'xls', 'xlsx', 'xlsm', 'xlsb', 'xlt', 'xltx', 'xltm', 'ods', 'csv',
  'ppt', 'pptx', 'pptm', 'pps', 'ppsx', 'ppsm', 'pot', 'potx', 'potm', 'odp',
]);

/** What "Open safely" will do with this file, when that is not simply "show it". */
function openNote(name: string, health: Health): string {
  const type = name.includes('.') ? name.slice(name.lastIndexOf('.') + 1).toLowerCase() : '';
  if (BROWSER_TYPES.has(type)) return '';
  if (DOCUMENT_TYPES.has(type)) {
    return health.viewer
      ? ''
      : 'Office documents are only shown in their folder until a document viewer is added. Right-click the helper’s shield icon and choose "Add document viewer".';
  }
  return 'This type of file is shown in its folder inside the sandbox and not started.';
}

function duration(seconds: number): string {
  if (seconds < 90) return `${seconds} seconds`;
  return `${Math.floor(seconds / 60)} minutes`;
}

function activityNodes(activity: ActivityReading): HTMLElement[] {
  if (activity.status === 'unavailable') {
    return [el('p', 'The sandbox did not send back a log, so nothing can be said about what happened while the file was open.', 'quiet')];
  }
  if (activity.status === 'starting') return [];
  if (activity.findings.length > 0) {
    const list = el('ul');
    for (const seen of activity.findings) list.append(el('li', seen.text, seen.severity === 'high' ? 'bad' : 'warn'));
    return [el('p', 'Seen in the sandbox:', 'bad'), list];
  }
  return [
    el(
      'p',
      activity.status === 'watching'
        ? `Watching what happens in the sandbox. Nothing unusual so far (${duration(activity.seconds)}).`
        : `Nothing unusual was recorded while the file was open (${duration(activity.seconds)}). That does not prove the file is harmless.`,
      'quiet',
    ),
  ];
}

function lookupText(lookup: LookupResult): string {
  if (lookup.status === 'found') {
    const flagged = lookup.malicious + lookup.suspicious;
    return flagged > 0 ? `VirusTotal: flagged by ${flagged} of ${lookup.engines} scanners` : `VirusTotal: not flagged by any of ${lookup.engines} scanners`;
  }
  if (lookup.status === 'unknown') return 'VirusTotal: never seen before';
  if (lookup.status === 'not-checked') return 'VirusTotal: not looked up (4 lookups a minute on a free key)';
  return 'VirusTotal: the lookup failed';
}

export function renderHelper(root: HTMLElement, state: HelperState, actions: HelperActions): void {
  root.replaceChildren();
  root.append(el('h1', 'Mail Check helper'));

  if (state.phase === 'connecting') {
    root.append(el('p', 'Looking for the helper on this PC…', 'status'));
    return;
  }
  if (state.phase === 'unreachable') {
    root.append(el('p', 'Could not reach the Mail Check helper on this PC.', 'status status-error'));
    const steps = el('ol');
    const first = el('li', 'Check the helper is running: look for its shield icon next to the clock. If it is not installed, ');
    const link = el('a', 'download it here');
    link.href = HELPER_DOWNLOAD_URL;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    first.append(link, '.');
    steps.append(first, el('li', 'If a prompt asked whether this page may reach apps on this device, choose Allow.'));
    const retry = el('button', 'Try again');
    retry.addEventListener('click', () => actions.retry());
    root.append(steps, retry);
    return;
  }
  if (state.phase === 'waiting') {
    root.append(el('p', 'Connected. Waiting for the email from Outlook…', 'status'));
    return;
  }

  const flagged = state.verdict === 'high-risk';
  if (state.files.length === 0) root.append(el('p', 'This email has no attachments the helper can scan.', 'quiet'));
  for (const file of state.files) {
    const box = el('section', '', 'file');
    box.append(el('h2', file.name));
    const defender = file.defender;
    const line = el('p', defender ? DEFENDER_TEXT[defender.status] : 'Scanning with Microsoft Defender…', defender?.status === 'threat' ? 'bad' : 'quiet');
    if (defender?.status === 'threat' && defender.threat) line.textContent += `: ${defender.threat}`;
    box.append(line);
    const lookup = state.lookups.find((l) => l.kind === 'file' && l.value === file.sha256);
    if (lookup) box.append(el('p', lookupText(lookup), lookup.malicious + lookup.suspicious > 0 ? 'bad' : 'quiet'));

    const sha256 = file.sha256;
    if (sha256 && state.health.sandbox !== 'not-enabled') {
      const dangerous = flagged || defender?.status === 'threat';
      const button = el('button', 'Open safely in Windows Sandbox');
      const warning = el('p', '', 'bad');
      let confirmed = !dangerous;
      button.addEventListener('click', () => {
        if (!confirmed) {
          confirmed = true;
          button.textContent = 'Open anyway, in the sandbox';
          warning.textContent = 'This email or file has been flagged as dangerous. The sandbox is strong protection but not a guarantee. Only continue if you need to see the file.';
          return;
        }
        actions.openSafely(sha256, file.name);
      });
      box.append(button, warning);
      const note = openNote(file.name, state.health);
      if (note) box.append(el('p', note, 'quiet'));
    }
    const logged = file.opened === 'started' && file.activity && file.activity.status !== 'starting' ? file.activity : null;
    if (logged) box.append(...activityNodes(logged));
    else if (file.opened) box.append(el('p', OPEN_TEXT[file.opened], file.opened === 'started' ? 'quiet' : 'bad'));
    root.append(box);
  }

  const sites = state.lookups.filter((l) => l.kind === 'domain');
  if (sites.length) {
    const box = el('section', '', 'file');
    box.append(el('h2', 'Sites the email links to'));
    const list = el('ul');
    for (const site of sites) list.append(el('li', `${site.value}. ${lookupText(site)}`, site.malicious + site.suspicious > 0 ? 'bad' : ''));
    box.append(list);
    root.append(box);
  }

  if (state.working) root.append(el('p', 'Working…', 'status'));
  if (state.health.sandbox === 'not-enabled') {
    root.append(el('p', 'Windows Sandbox is not turned on, so files cannot be opened safely yet. Right-click the helper’s shield icon next to the clock and choose "Turn on Windows Sandbox".', 'quiet'));
  }
  if (!state.lookupsConfigured) {
    root.append(el('p', 'VirusTotal lookups are off. To turn them on, right-click the helper’s shield icon and choose "Set VirusTotal key".', 'quiet'));
  }
  root.append(el('p', 'These checks cannot prove a file is harmless.', 'limit'));
}
