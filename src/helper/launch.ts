// Panel side of the helper: opens the helper window and passes it the email.
import type { EmailInput, Report } from '../types';
import { MAX_ATTACHMENT_BYTES } from '../analyze';
import { toBase64, toChunks, type HelperPayload, type HelperResults } from './protocol';

/** The helper exists for Windows only, so the button is not shown elsewhere. */
export function helperCouldExist(): boolean {
  return /Windows/i.test(navigator.userAgent) && typeof Office.context.ui?.displayDialogAsync === 'function';
}

export function buildPayload(email: EmailInput, report: Report): HelperPayload {
  return {
    verdict: report.verdict,
    files: email.attachments
      .filter((a) => a.kind === 'file' && a.bytes && a.bytes.length <= MAX_ATTACHMENT_BYTES)
      .map((a) => ({ name: a.name, base64: toBase64(a.bytes as Uint8Array) })),
    domains: report.domains,
  };
}

/** Opens the helper window. Calls back with results when it has them, or with a message if it could not open. */
export function openHelper(payload: HelperPayload, onResults: (results: HelperResults) => void, onProblem: (message: string) => void): void {
  const url = new URL('helper.html', window.location.href).href;
  Office.context.ui.displayDialogAsync(url, { height: 80, width: 30, displayInIframe: false }, (opened) => {
    if (opened.status !== Office.AsyncResultStatus.Succeeded) {
      onProblem('Could not open the helper window. If Outlook asked to allow a new window, choose Allow and try again.');
      return;
    }
    const dialog = opened.value;
    dialog.addEventHandler(Office.EventType.DialogMessageReceived, (arg) => {
      if (!('message' in arg)) return;
      let message: { t?: string; results?: HelperResults };
      try {
        message = JSON.parse(arg.message);
      } catch {
        return;
      }
      if (message.t === 'ready') {
        if (typeof dialog.messageChild !== 'function') {
          onProblem('This version of Outlook cannot pass the email to the helper window.');
          return;
        }
        // One piece at a time, leaving Outlook room to deliver each.
        const chunks = toChunks(payload);
        const sendNext = (index: number) => {
          if (index >= chunks.length) return;
          dialog.messageChild(chunks[index]);
          setTimeout(() => sendNext(index + 1), 15);
        };
        sendNext(0);
      } else if (message.t === 'results' && message.results) {
        onResults(message.results);
      }
    });
  });
}
