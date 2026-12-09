import { beforeEach, describe, expect, it } from 'vitest';
import { readEmail } from '../src/outlook';

type Result = { status: string; value?: unknown; error?: { message: string } };
const ok = (value: unknown): Result => ({ status: 'succeeded', value });
const fail = (message: string): Result => ({ status: 'failed', error: { message } });

interface FakeOptions {
  headers?: string;
  attachments?: { id: string; name: string; size: number; isInline?: boolean }[];
  content?: Record<string, Result>;
  supports19?: boolean;
}

function install(opts: FakeOptions) {
  (globalThis as Record<string, unknown>).Office = {
    AsyncResultStatus: { Succeeded: 'succeeded', Failed: 'failed' },
    CoercionType: { Html: 'html' },
    MailboxEnums: { AttachmentContentFormat: { Base64: 'base64', Url: 'url', Eml: 'eml', ICalendar: 'iCalendar' } },
    context: { requirements: { isSetSupported: (_: string, v: string) => (v === '1.9' ? opts.supports19 !== false : true) } },
  };
  const fetched: string[] = [];
  const item = {
    from: { displayName: 'Alice', emailAddress: 'alice@example.com' },
    subject: 'Hi',
    attachments: (opts.attachments ?? []).map((a) => ({ isInline: false, ...a })),
    body: { getAsync: (_type: string, cb: (r: Result) => void) => cb(ok('<p>body</p>')) },
    getAllInternetHeadersAsync: (cb: (r: Result) => void) => cb(ok(opts.headers ?? 'Subject: Hi\r\n')),
    getAttachmentContentAsync: (id: string, cb: (r: Result) => void) => {
      fetched.push(id);
      cb(opts.content?.[id] ?? fail('missing'));
    },
  };
  return { item: item as unknown as Office.MessageRead, fetched };
}

beforeEach(() => {
  delete (globalThis as Record<string, unknown>).Office;
});

describe('readEmail', () => {
  it('reads sender, subject, body and headers', async () => {
    const { item } = install({ headers: 'Reply-To: Bob <bob@other.example>\r\nSubject: Hi\r\n' });
    const email = await readEmail(item);
    expect(email.from).toEqual({ name: 'Alice', address: 'alice@example.com' });
    expect(email.subject).toBe('Hi');
    expect(email.bodyHtml).toBe('<p>body</p>');
    expect(email.headers).toContain('Reply-To');
    expect(email.replyTo).toEqual(['bob@other.example']);
  });
  it('has null headers when Outlook is too old to provide them', async () => {
    const { item } = install({ supports19: false });
    const email = await readEmail(item);
    expect(email.headers).toBeNull();
    expect(email.replyTo).toEqual([]);
  });
  it('decodes a file attachment', async () => {
    const { item } = install({
      attachments: [{ id: '1', name: 'a.txt', size: 3 }],
      content: { '1': ok({ format: 'base64', content: btoa('abc') }) },
    });
    const [att] = (await readEmail(item)).attachments;
    expect(att).toMatchObject({ name: 'a.txt', size: 3, kind: 'file', isInline: false });
    expect(att.bytes).toEqual(new Uint8Array([0x61, 0x62, 0x63]));
  });
  it('treats a cloud attachment as a link', async () => {
    const { item } = install({
      attachments: [{ id: '1', name: 'shared.docx', size: 0 }],
      content: { '1': ok({ format: 'url', content: 'https://contoso.sharepoint.com/x' }) },
    });
    const [att] = (await readEmail(item)).attachments;
    expect(att).toMatchObject({ kind: 'cloud', url: 'https://contoso.sharepoint.com/x' });
    expect(att.bytes).toBeUndefined();
  });
  it('marks attached emails and invitations as items', async () => {
    const { item } = install({
      attachments: [{ id: '1', name: 'FW', size: 9 }, { id: '2', name: 'invite.ics', size: 9 }],
      content: { '1': ok({ format: 'eml', content: 'x' }), '2': ok({ format: 'iCalendar', content: 'x' }) },
    });
    const atts = (await readEmail(item)).attachments;
    expect(atts.map((a) => a.kind)).toEqual(['item', 'item']);
    expect(atts.map((a) => a.itemFormat)).toEqual(['eml', 'ics']);
    expect(atts.map((a) => a.text)).toEqual(['x', 'x']);
  });
  it('records a failed retrieval and still returns the other attachments', async () => {
    const { item } = install({
      attachments: [{ id: '1', name: 'lost.pdf', size: 5 }, { id: '2', name: 'ok.txt', size: 3 }],
      content: { '1': fail('nope'), '2': ok({ format: 'base64', content: btoa('abc') }) },
    });
    const [lost, fine] = (await readEmail(item)).attachments;
    expect(lost).toMatchObject({ name: 'lost.pdf', kind: 'file', error: 'Outlook could not provide this attachment.' });
    expect(lost.bytes).toBeUndefined();
    expect(fine.bytes).toHaveLength(3);
  });
  it('does not fetch attachments over 25 MB', async () => {
    const { item, fetched } = install({ attachments: [{ id: '1', name: 'big.iso', size: 26 * 1024 * 1024 }] });
    const [att] = (await readEmail(item)).attachments;
    expect(fetched).toEqual([]);
    expect(att.error).toBe('Larger than 25 MB.');
  });
  it('keeps the inline flag', async () => {
    const { item } = install({
      attachments: [{ id: '1', name: 'image001.png', size: 3, isInline: true }],
      content: { '1': ok({ format: 'base64', content: btoa('abc') }) },
    });
    expect((await readEmail(item)).attachments[0].isInline).toBe(true);
  });
});
