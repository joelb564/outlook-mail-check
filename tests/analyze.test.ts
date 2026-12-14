import { describe, expect, it } from 'vitest';
import { strToU8, zipSync } from 'fflate';
import { analyze, MAX_ATTACHMENT_BYTES, sha256Hex } from '../src/analyze';
import type { AttachmentInput } from '../src/types';
import { makeEmail } from './helpers';

const file = (name: string, bytes: Uint8Array, extra: Partial<AttachmentInput> = {}): AttachmentInput => ({
  name, size: bytes.length, isInline: false, kind: 'file', bytes, ...extra,
});
const PDF = strToU8('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
const macroDoc = zipSync({ 'word/document.xml': strToU8('<d/>'), 'word/vbaProject.bin': strToU8('Document_Open') });

describe('sha256Hex', () => {
  it('matches the known digest of "abc"', async () => {
    expect(await sha256Hex(strToU8('abc'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('analyze', () => {
  it('gives no-problems for a clean email', async () => {
    const r = await analyze(makeEmail());
    expect(r.verdict).toBe('no-problems');
    expect(r.findings.filter((f) => f.severity !== 'info')).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
  it('combines sender and attachment findings, worst first', async () => {
    const r = await analyze(
      makeEmail({
        headers: 'Authentication-Results: mx; spf=softfail; dkim=none; dmarc=fail\r\n',
        attachments: [file('invoice.docm', macroDoc)],
      }),
    );
    expect(r.verdict).toBe('high-risk');
    expect(r.findings.map((f) => f.area)).toEqual(expect.arrayContaining(['sender', 'attachment']));
    const order = r.findings.map((f) => f.severity);
    expect(order).toEqual([...order].sort((a, b) => 'high suspicious info'.indexOf(a) - 'high suspicious info'.indexOf(b)));
    expect(r.findings.find((f) => f.id === 'office-macro-autorun')?.subject).toBe('invoice.docm');
  });
  it('hashes each checked attachment', async () => {
    const r = await analyze(makeEmail({ attachments: [file('a.pdf', PDF)] }));
    expect(r.hashes).toEqual([{ name: 'a.pdf', sha256: await sha256Hex(PDF) }]);
  });
  it('collects link domains', async () => {
    const r = await analyze(makeEmail({ bodyHtml: '<a href="https://www.example.org/x">x</a>' }));
    expect(r.domains).toEqual(['example.org']);
    expect(r.links).toEqual([{ text: 'x', url: 'https://www.example.org/x', host: 'www.example.org' }]);
  });
  it('does not analyse an attachment over the size limit', async () => {
    const big = file('big.bin', new Uint8Array(8), { size: MAX_ATTACHMENT_BYTES + 1 });
    const r = await analyze(makeEmail({ attachments: [big] }));
    expect(r.notChecked).toEqual([{ subject: 'big.bin', reason: 'Larger than 25 MB.' }]);
    expect(r.hashes).toEqual([]);
  });
  it('reports an attachment Outlook withheld and still checks the others', async () => {
    const missing: AttachmentInput = {
      name: 'lost.docx', size: 10, isInline: false, kind: 'file', error: 'Outlook could not provide this attachment.',
    };
    const r = await analyze(makeEmail({ attachments: [missing, file('setup.exe', new Uint8Array([0x4d, 0x5a]))] }));
    expect(r.notChecked).toEqual([{ subject: 'lost.docx', reason: 'Outlook could not provide this attachment.' }]);
    expect(r.findings.some((f) => f.id === 'type-dangerous' && f.subject === 'setup.exe')).toBe(true);
  });
  it('reports attached emails as not checked', async () => {
    const item: AttachmentInput = { name: 'FW: hello', size: 10, isInline: false, kind: 'item' };
    const r = await analyze(makeEmail({ attachments: [item] }));
    expect(r.notChecked).toEqual([{ subject: 'FW: hello', reason: 'Attached emails and calendar items are not checked.' }]);
  });
  it('checks a cloud attachment as a link', async () => {
    const cloud: AttachmentInput = { name: 'shared.docx', size: 0, isInline: false, kind: 'cloud', url: 'http://192.0.2.7/shared.docx' };
    const r = await analyze(makeEmail({ attachments: [cloud] }));
    expect(r.findings.find((f) => f.id === 'link-ip')?.subject).toBe('shared.docx');
    expect(r.hashes).toEqual([]);
  });
  it('checks a zip archive and an Office document by content', async () => {
    const zip = zipSync({ 'run.js': strToU8('x') });
    const r = await analyze(makeEmail({ attachments: [file('files.zip', zip), file('doc.docx', macroDoc)] }));
    expect(r.findings.some((f) => f.id === 'archive-dangerous')).toBe(true);
    expect(r.findings.some((f) => f.id === 'office-macro-autorun')).toBe(true);
    expect(r.findings.some((f) => f.id === 'archive-dangerous' && f.subject === 'doc.docx')).toBe(false);
  });
});

describe('files sent as a sharing link instead of an attachment', () => {
  const body = (text: string, href = 'https://1drv.ms/b/c/abc123') => makeEmail({ bodyHtml: `<p>Hi</p><a href="${href}">${text}</a>` });

  it('says a file named in a sharing link is not attached and was not checked', async () => {
    const r = await analyze(body('remittance-advice.pdf'));
    expect(r.findings).toEqual([
      {
        id: 'link-file-share',
        severity: 'info',
        area: 'links',
        subject: '1drv.ms',
        reason: '"remittance-advice.pdf" is not attached. It is a link to a file-sharing service (1drv.ms), and whatever is stored there was not checked.',
      },
    ]);
    expect(r.notChecked).toEqual([
      { subject: 'remittance-advice.pdf', reason: 'Not attached. It is stored on 1drv.ms, so Mail Check could not look inside it.' },
    ]);
  });
  it('counts any other sharing link as not checked too', async () => {
    const r = await analyze(body('View the folder'));
    expect(r.findings.map((f) => f.reason)).toEqual(['The link opens a file-sharing or form service (1drv.ms). Whatever is stored there was not checked.']);
    expect(r.notChecked).toEqual([{ subject: 'Link to 1drv.ms', reason: 'Whatever is stored there was not checked.' }]);
  });
  it('does not take a website name in the link text for a file name', async () => {
    const r = await analyze(body('dropbox.com', 'https://www.dropbox.com/s/abc/x'));
    expect(r.notChecked.map((n) => n.subject)).toEqual(['Link to dropbox.com']);
  });
  it('lists the same sharing link once', async () => {
    const r = await analyze(makeEmail({ bodyHtml: '<a href="https://1drv.ms/b/c/abc123">a.pdf</a> <a href="https://1drv.ms/b/c/abc123">a.pdf</a>' }));
    expect(r.notChecked).toHaveLength(1);
  });
  it('leaves ordinary links out of the not-checked list', async () => {
    const r = await analyze(body('report.pdf', 'https://www.example.org/report'));
    expect(r.notChecked).toEqual([]);
  });
  it('says a cloud attachment was not checked', async () => {
    const cloud: AttachmentInput = { name: 'shared.docx', size: 0, isInline: false, kind: 'cloud', url: 'https://1drv.ms/w/c/abc123' };
    const r = await analyze(makeEmail({ attachments: [cloud] }));
    expect(r.notChecked).toEqual([{ subject: 'shared.docx', reason: 'Not attached. It is stored on 1drv.ms, so Mail Check could not look inside it.' }]);
  });
});
