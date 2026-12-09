import { describe, expect, it } from 'vitest';
import { qrPixels } from './helpers-qr';
import { strToU8, zipSync } from 'fflate';
import { analyze, type DecodeImage, type Pixels } from '../src/analyze';
import { readQr } from '../src/checks/qr';
import type { AttachmentInput } from '../src/types';
import { ids, makeEmail } from './helpers';

const blank: Pixels = { data: new Uint8ClampedArray(100 * 100 * 4).fill(255), width: 100, height: 100 };

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
/** A stand-in image: PNG signature plus one byte saying which picture it "contains". */
const image = (kind: number) => Uint8Array.from([...PNG, kind]);
const decoder: DecodeImage = async (bytes) => {
  if (bytes[8] === 1) return qrPixels('http://192.0.2.7/login');
  if (bytes[8] === 2) return qrPixels('WIFI:S:guest;T:WPA;P:hello;;');
  if (bytes[8] === 3) return qrPixels('https://www.example.org/menu');
  if (bytes[8] === 9) throw new Error('decoder exploded');
  return blank;
};
const file = (name: string, bytes: Uint8Array, isInline = false): AttachmentInput => ({ name, size: bytes.length, isInline, kind: 'file', bytes });
const run = (attachments: AttachmentInput[]) => analyze(makeEmail({ attachments }), { decodeImage: decoder });

describe('readQr', () => {
  it('reads the text stored in a QR code', () => {
    expect(readQr(qrPixels('https://www.example.org/menu'))).toBe('https://www.example.org/menu');
  });
  it('returns null for a picture with no QR code', () => {
    expect(readQr(blank)).toBeNull();
  });
});

describe('QR codes in the email', () => {
  it('reveals where a QR code leads and checks that destination', async () => {
    const r = await run([file('scan-me.png', image(1))]);
    const qr = r.findings.find((f) => f.id === 'qr-link');
    expect(qr?.severity).toBe('suspicious');
    expect(qr?.subject).toBe('scan-me.png');
    expect(qr?.reason).toContain('192.0.2.7');
    expect(ids(r.findings)).toContain('link-ip');
    expect(r.links).toEqual([{ text: '(QR code in scan-me.png)', url: 'http://192.0.2.7/login', host: '192.0.2.7' }]);
  });
  it('checks pictures shown inside the message body too', async () => {
    const r = await run([file('image001.png', image(1), true)]);
    expect(ids(r.findings)).toContain('qr-link');
  });
  it('lists an ordinary QR link without the numeric-address finding', async () => {
    const r = await run([file('menu.png', image(3))]);
    expect(ids(r.findings)).toEqual(['qr-link']);
    expect(r.domains).toContain('example.org');
  });
  it('notes a QR code that holds text, not a link', async () => {
    const r = await run([file('wifi.png', image(2))]);
    expect(r.findings.find((f) => f.id === 'qr-text')?.severity).toBe('info');
    expect(ids(r.findings)).not.toContain('qr-link');
  });
  it('reports nothing for a picture with no QR code', async () => {
    const r = await run([file('photo.png', image(0))]);
    expect(r.findings).toEqual([]);
    expect(r.links).toEqual([]);
  });
  it('finds a QR code in a picture inside a Word document', async () => {
    const docx = zipSync({ '[Content_Types].xml': strToU8('<Types/>'), 'word/document.xml': strToU8('<d/>'), 'word/media/image1.png': image(1) });
    const r = await run([file('policy-update.docx', docx)]);
    expect(r.findings.find((f) => f.id === 'qr-link')?.subject).toBe('policy-update.docx');
    expect(r.links[0].text).toBe('(QR code in policy-update.docx)');
  });
  it('carries on when a picture cannot be decoded', async () => {
    const r = await run([file('broken.png', image(9)), file('scan-me.png', image(1))]);
    expect(ids(r.findings)).toContain('qr-link');
  });
  it('skips QR reading when no decoder is available', async () => {
    const r = await analyze(makeEmail({ attachments: [file('scan-me.png', image(1))] }));
    expect(r.findings).toEqual([]);
  });
});
