import { analyze } from './analyze';
import { mergeHelperResults } from './helper/findings';
import { buildPayload, helperCouldExist, openHelper } from './helper/launch';
import { readEmail } from './outlook';
import { decodeImage } from './pixels';
import { renderError, renderLoading, renderReport } from './render';
import type { EmailInput, Report } from './types';

let run = 0;

/**
 * The Windows helper (Defender scan and Windows Sandbox) is parked until the
 * panel's own checks are finished. Its code stays; the button is not shown.
 */
const SHOW_HELPER = false;

/** On Windows, offer the optional helper: a Defender scan and opening attachments in Windows Sandbox. */
function addHelperSection(root: HTMLElement, email: EmailInput, report: Report, mine: number): void {
  if (!SHOW_HELPER || !helperCouldExist()) return;
  const section = document.createElement('section');
  section.className = 'helper';
  const heading = document.createElement('h2');
  heading.textContent = 'Windows helper';
  const about = document.createElement('p');
  about.className = 'quiet';
  about.textContent = 'Scan attachments with Microsoft Defender and open them in Windows Sandbox. Needs the Mail Check helper running on this PC.';
  const button = document.createElement('button');
  button.textContent = 'Scan with the Windows helper';
  const problem = document.createElement('p');
  problem.className = 'status status-error';
  button.addEventListener('click', () => {
    problem.textContent = '';
    openHelper(
      buildPayload(email, report),
      (results) => {
        if (mine !== run) return; // the panel has moved to another email
        const merged = mergeHelperResults(report, results);
        renderReport(root, merged);
        addHelperSection(root, email, merged, mine);
      },
      (message) => {
        problem.textContent = message;
      },
    );
  });
  section.append(heading, about, button, problem);
  root.append(section);
}

async function check(root: HTMLElement): Promise<void> {
  const mine = ++run;
  const item = Office.context.mailbox?.item as Office.MessageRead | undefined;
  if (!item) {
    renderError(root, 'Open an email to check it.');
    return;
  }
  renderLoading(root);
  try {
    const email = await readEmail(item);
    const report = await analyze(email, { decodeImage });
    // A pinned panel can move to another email mid-check; drop stale results.
    if (mine !== run) return;
    renderReport(root, report);
    addHelperSection(root, email, report, mine);
  } catch (error) {
    if (mine === run) {
      renderError(root, `Could not check this email: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}

Office.onReady(() => {
  const root = document.getElementById('app');
  if (!root) return;
  Office.context.mailbox?.addHandlerAsync?.(Office.EventType.ItemChanged, () => void check(root));
  void check(root);
});
