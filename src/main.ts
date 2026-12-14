import { analyze } from './analyze';
import { readEmail } from './outlook';
import { decodeImage } from './pixels';
import { renderError, renderLoading, renderReport } from './render';

let run = 0;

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
