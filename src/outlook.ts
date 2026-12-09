import type { AttachmentInput, EmailInput } from './types';
import { MAX_ATTACHMENT_BYTES } from './analyze';
import { getHeader } from './checks/sender';

const ADDRESS = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;

/** Wrap one Office.js callback-style call; resolves null on failure. */
function call<T>(start: (callback: (result: Office.AsyncResult<T>) => void) => void): Promise<T | null> {
  return new Promise((resolve) => {
    try {
      start((result) => resolve(result.status === Office.AsyncResultStatus.Succeeded ? result.value : null));
    } catch {
      resolve(null);
    }
  });
}

function decodeBase64(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function readAttachment(item: Office.MessageRead, details: Office.AttachmentDetails): Promise<AttachmentInput> {
  const base = { name: details.name, size: details.size, isInline: details.isInline };
  if (details.size > MAX_ATTACHMENT_BYTES) {
    return { ...base, kind: 'file', error: 'Larger than 25 MB.' };
  }
  const content = await call<Office.AttachmentContent>((cb) => item.getAttachmentContentAsync(details.id, cb));
  if (!content) {
    return { ...base, kind: 'file', error: 'Outlook could not provide this attachment.' };
  }
  const formats = Office.MailboxEnums.AttachmentContentFormat;
  if (content.format === formats.Url) {
    return { ...base, kind: 'cloud', url: content.content };
  }
  if (content.format === formats.Eml || content.format === formats.ICalendar) {
    return { ...base, kind: 'item', itemFormat: content.format === formats.Eml ? 'eml' : 'ics', text: content.content };
  }
  try {
    return { ...base, kind: 'file', bytes: decodeBase64(content.content) };
  } catch {
    return { ...base, kind: 'file', error: 'Outlook could not provide this attachment.' };
  }
}

/** Read the open email from Outlook into plain data. Nothing is opened or rendered. */
export async function readEmail(item: Office.MessageRead): Promise<EmailInput> {
  const supportsHeaders = Office.context.requirements.isSetSupported('Mailbox', '1.9');
  const headers = supportsHeaders ? await call<string>((cb) => item.getAllInternetHeadersAsync(cb)) : null;
  const bodyHtml = (await call<string>((cb) => item.body.getAsync(Office.CoercionType.Html, cb))) ?? '';

  const replyToHeader = headers ? getHeader(headers, 'Reply-To') : null;
  const replyTo = (replyToHeader?.match(ADDRESS) ?? []).map((a) => a.toLowerCase());

  const attachments: AttachmentInput[] = [];
  for (const details of item.attachments ?? []) {
    attachments.push(await readAttachment(item, details));
  }

  return {
    from: { name: item.from?.displayName ?? '', address: item.from?.emailAddress ?? '' },
    replyTo,
    subject: item.subject ?? '',
    headers,
    bodyHtml,
    attachments,
  };
}
