import { describe, expect, it } from 'vitest';
import { strToU8, zipSync } from 'fflate';
import { analyze } from '../src/analyze';
import type { AttachmentInput } from '../src/types';
import { ids, makeEmail } from './helpers';

const b64 = (bytes: Uint8Array) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(''));
const macroDoc = zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'word/document.xml': strToU8('<d/>'), 'word/vbaProject.bin': strToU8('Document_Open') });

function eml(opts: { html?: string; text?: string; attachments?: { name: string; bytes: Uint8Array; type?: string }[] }): string {
  const parts: string[] = [];
  if (opts.html !== undefined) parts.push(`Content-Type: text/html; charset=utf-8\r\n\r\n${opts.html}\r\n`);
  if (opts.text !== undefined) parts.push(`Content-Type: text/plain; charset=utf-8\r\n\r\n${opts.text}\r\n`);
  for (const a of opts.attachments ?? []) {
    parts.push(
      `Content-Type: ${a.type ?? 'application/octet-stream'}; name="${a.name}"\r\nContent-Disposition: attachment; filename="${a.name}"\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64(a.bytes)}\r\n`,
    );
  }
  return (
    'From: Bob <bob@example.net>\r\nTo: you@example.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\n' +
    'Content-Type: multipart/mixed; boundary="BOUND"\r\n\r\n' +
    parts.map((p) => `--BOUND\r\n${p}`).join('') +
    '--BOUND--\r\n'
  );
}
const item = (name: string, text: string, itemFormat: 'eml' | 'ics' = 'eml'): AttachmentInput => ({ name, size: text.length, isInline: false, kind: 'item', itemFormat, text });
const run = (attachments: AttachmentInput[]) => analyze(makeEmail({ attachments }));

describe('emails attached to the email', () => {
  const inner = eml({ html: '<p><a href="http://192.0.2.7/pay">Pay now</a></p>', attachments: [{ name: 'invoice.docm', bytes: macroDoc }] });

  it('checks the links and attachments inside an attached email', async () => {
    const r = await run([item('FW: Invoice', inner)]);
    expect(r.verdict).toBe('high-risk');
    expect(ids(r.findings)).toContain('link-ip');
    expect(r.findings.find((f) => f.id === 'office-macro-autorun')?.subject).toBe('invoice.docm (inside FW: Invoice)');
    expect(r.links).toEqual([{ text: 'Pay now (in attached email FW: Invoice)', url: 'http://192.0.2.7/pay', host: '192.0.2.7' }]);
    expect(r.hashes.map((h) => h.name)).toEqual(['invoice.docm (inside FW: Invoice)']);
    expect(r.notChecked).toEqual([]);
  });
  it('treats a saved .eml file the same way', async () => {
    const bytes = strToU8(inner);
    const r = await run([{ name: 'message.eml', size: bytes.length, isInline: false, kind: 'file', bytes }]);
    expect(ids(r.findings)).toContain('link-ip');
    expect(r.findings.some((f) => f.subject === 'invoice.docm (inside message.eml)')).toBe(true);
  });
  it('checks addresses written in a plain-text attached email', async () => {
    const r = await run([item('note', eml({ text: 'Please visit http://192.0.2.7/login today' }))]);
    expect(ids(r.findings)).toContain('link-ip');
  });
  it('follows an email attached inside the attached email', async () => {
    const outer = eml({ html: '<p>see attached</p>', attachments: [{ name: 'original.eml', bytes: strToU8(inner), type: 'message/rfc822' }] });
    const r = await run([item('FW: FW: Invoice', outer)]);
    expect(ids(r.findings)).toContain('office-macro-autorun');
  });
  it('stops at a sensible depth and says so', async () => {
    let nested = inner;
    for (let i = 0; i < 6; i++) nested = eml({ html: '<p>x</p>', attachments: [{ name: `level${i}.eml`, bytes: strToU8(nested), type: 'message/rfc822' }] });
    const r = await run([item('deep', nested)]);
    expect(r.notChecked.some((n) => n.reason === 'Attached emails are nested too deeply to check.')).toBe(true);
  });
  it('reports nothing for a harmless attached email', async () => {
    const r = await run([item('FW: lunch', eml({ html: '<p>See you at <a href="https://www.example.org/">the cafe</a></p>' }))]);
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
  it('says so when an attached email cannot be read', async () => {
    const r = await run([{ name: 'FW: hello', size: 10, isInline: false, kind: 'item' }]);
    expect(r.notChecked).toEqual([{ subject: 'FW: hello', reason: 'Attached emails and calendar items are not checked.' }]);
  });
  it('says a saved Outlook message cannot be looked inside', async () => {
    const ole = Uint8Array.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0, 0, 0]);
    const r = await run([{ name: 'saved.msg', size: ole.length, isInline: false, kind: 'file', bytes: ole }]);
    expect(r.notChecked).toEqual([{ subject: 'saved.msg', reason: 'Saved Outlook messages (.msg) cannot be looked inside.' }]);
  });
});

describe('calendar invitations', () => {
  it('checks links in an invitation', async () => {
    const ics = 'BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Review\r\nDESCRIPTION:Join at http://192.0.2.7/meet\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n';
    const r = await run([item('Review.ics', ics, 'ics')]);
    expect(ids(r.findings)).toContain('link-ip');
    expect(r.links[0].text).toBe('(in invitation Review.ics)');
  });
  it('reports nothing for an invitation without links', async () => {
    const r = await run([item('Lunch.ics', 'BEGIN:VCALENDAR\r\nSUMMARY:Lunch\r\nEND:VCALENDAR\r\n', 'ics')]);
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
});
