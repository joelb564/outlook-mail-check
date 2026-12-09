import { describe, expect, it } from 'vitest';
import qrcode from 'qrcode-generator';
import { strToU8, zipSync } from 'fflate';
import { analyze, type ImageDecoder, type Pixels } from '../src/analyze';
import { readQr } from '../src/checks/qr';
import type { AttachmentInput } from '../src/types';
import { ids, makeEmail } from './helpers';

/** Draw a QR code for `text` as raw pixels, the way a decoded image would arrive. */
function qrPixels(text: string, scale = 6, margin = 4): Pixels {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const size = (n + margin * 2) * scale;
  const data = new Uint8ClampedArray(size * size * 4).fill(255);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const r = Math.floor(y / scale) - margin;
      const c = Math.floor(x / scale) - margin;
      if (r >= 0 && c >= 0 && r < n && c < n && qr.isDark(r, c)) {
        const i = (y * size + x) * 4;
        data[i] = data[i + 1] = data[i + 2] = 0;
      }
    }
  }
  return { data, width: size, height: size };
}
const blank: Pixels = { data: new Uint8ClampedArray(100 * 100 * 4).fill(255), width: 100, height: 100 };

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
/** A stand-in image: PNG signature plus one byte saying which picture it "contains". */
const image = (kind: number) => Uint8Array.from([...PNG, kind]);
const decoder: ImageDecoder = async (bytes) => {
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
