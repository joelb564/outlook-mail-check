// Ways of hiding a QR code from a reader that only looks at one whole picture at a time.
import { describe, expect, it } from 'vitest';
import { zlibSync } from 'fflate';
import { analyze, type DecodeImage, type Pixels } from '../src/analyze';
import { readAllQr } from '../src/checks/qr';
import type { AttachmentInput } from '../src/types';
import { ids, makeEmail } from './helpers';
import { blankPixels, crop, paste, qrMatrix, qrPixels } from './helpers-qr';

const URL_A = 'http://192.0.2.7/a';
const URL_B = 'https://www.example.org/b';
const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const file = (name: string, bytes: Uint8Array, isInline = false): AttachmentInput => ({ name, size: bytes.length, isInline, kind: 'file', bytes });
const latin1 = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

describe('readAllQr', () => {
  it('reads two QR codes in one picture', () => {
    const a = qrPixels(URL_A);
    const b = qrPixels(URL_B);
    const sheet = blankPixels(a.width + b.width + 40, Math.max(a.height, b.height) + 20);
    paste(sheet, a, 0, 10);
    paste(sheet, b, a.width + 40, 10);
    expect(readAllQr(sheet).sort()).toEqual([URL_A, URL_B].sort());
  });
  it('reads a small QR code in the corner of a large picture', () => {
    const code = qrPixels(URL_A, 3);
    const sheet = blankPixels(2600, 2200);
    paste(sheet, code, 2600 - code.width - 30, 2200 - code.height - 30);
    expect(readAllQr(sheet)).toEqual([URL_A]);
  }, 20000);
  it('reads four QR codes arranged in a square', () => {
    const urls = [URL_A, URL_B, 'https://www.example.net/c', 'https://www.example.com/d'];
    const codes = urls.map((u) => qrPixels(u, 4));
    const side = Math.max(...codes.map((c) => c.width)) + 20;
    const sheet = blankPixels(side * 2, side * 2);
    codes.forEach((c, i) => paste(sheet, c, (i % 2) * side, Math.floor(i / 2) * side));
    expect(readAllQr(sheet).sort()).toEqual([...urls].sort());
  });
  it('reads a QR code drawn at one pixel per square', () => {
    expect(readAllQr(qrPixels(URL_A, 1, 4))).toEqual([URL_A]);
  });
  it('returns nothing for a blank picture', () => {
    expect(readAllQr(blankPixels(300, 300))).toEqual([]);
  });
});

describe('a QR code split across pictures', () => {
  const whole = qrPixels(URL_A, 6);
  const half = Math.floor(whole.width / 2);
  const parts: Record<number, Pixels> = {
    1: crop(whole, 0, 0, half, whole.height),
    2: crop(whole, half, 0, whole.width - half, whole.height),
    3: crop(whole, 0, 0, whole.width, half),
    4: crop(whole, 0, half, whole.width, whole.height - half),
  };
  const decoder: DecodeImage = async (bytes) => parts[bytes[8]] ?? blankPixels(50, 50);
  const img = (n: number) => file(`image00${n}.png`, Uint8Array.from([...PNG, n]), true);

  it('is put back together when the halves sit side by side', async () => {
    const r = await analyze(makeEmail({ attachments: [img(1), img(2)] }), { decodeImage: decoder });
    const hit = r.findings.find((f) => f.id === 'qr-split');
    expect(hit?.severity).toBe('high');
    expect(hit?.subject).toBe('image001.png + image002.png');
    expect(ids(r.findings)).toContain('link-ip');
    expect(r.links.some((l) => l.url === URL_A)).toBe(true);
  });
  it('is put back together when the halves are stacked', async () => {
    const r = await analyze(makeEmail({ attachments: [img(3), img(4)] }), { decodeImage: decoder });
    expect(ids(r.findings)).toContain('qr-split');
  });
  it('does not invent a code from two unrelated pictures', async () => {
    const r = await analyze(makeEmail({ attachments: [img(7), img(8)] }), { decodeImage: decoder });
    expect(r.findings).toEqual([]);
  });
});

describe('a QR code drawn without a picture', () => {
  const m = qrMatrix(URL_A);
  const quiet = (row: boolean[]) => [false, false, false, false, ...row, false, false, false, false];
  const rows = [...Array(4).fill(m[0].map(() => false)), ...m, ...Array(4).fill(m[0].map(() => false))].map(quiet);

  it('is read from coloured table cells', async () => {
    const html =
      '<table cellspacing="0" cellpadding="0">' +
      rows.map((row) => `<tr>${row.map((d) => `<td width="4" height="4" bgcolor="${d ? '#000000' : '#ffffff'}"></td>`).join('')}</tr>`).join('') +
      '</table>';
    const r = await analyze(makeEmail({ bodyHtml: html }));
    const hit = r.findings.find((f) => f.id === 'qr-hidden');
    expect(hit?.severity).toBe('high');
    expect(ids(r.findings)).toContain('link-ip');
    expect(r.links).toEqual([{ text: '(QR code drawn in the email)', url: URL_A, host: '192.0.2.7' }]);
  });
  it('is read from table cells coloured with styles', async () => {
    const html =
      '<table>' +
      rows.map((row) => `<tr>${row.map((d) => `<td style="width:4px;height:4px;background-color:${d ? 'rgb(0, 0, 0)' : 'white'}"></td>`).join('')}</tr>`).join('') +
      '</table>';
    expect(ids((await analyze(makeEmail({ bodyHtml: html }))).findings)).toContain('qr-hidden');
  });
  it('is read from block characters, two per square', async () => {
    const text = rows.map((row) => row.map((d) => (d ? '██' : '  ')).join('')).join('\n');
    const r = await analyze(makeEmail({ bodyHtml: `<pre>${text}</pre>` }));
    expect(ids(r.findings)).toContain('qr-hidden');
  });
  it('is read from half-block characters on separate lines', async () => {
    const lines: string[] = [];
    for (let y = 0; y < rows.length; y += 2) {
      lines.push(rows[y].map((top, x) => { const bottom = rows[y + 1]?.[x] ?? false; return top && bottom ? '█' : top ? '▀' : bottom ? '▄' : ' '; }).join(''));
    }
    const html = lines.map((l) => `<div>${l.replace(/ /g, '&nbsp;')}</div>`).join('');
    expect(ids((await analyze(makeEmail({ bodyHtml: html }))).findings)).toContain('qr-hidden');
  });
  it('ignores ordinary layout tables and text', async () => {
    const table = '<table>' + Array.from({ length: 30 }, () => `<tr>${'<td bgcolor="#eeeeee">x</td>'.repeat(30)}</tr>`).join('') + '</table>';
    const r = await analyze(makeEmail({ bodyHtml: `${table}<pre>████ SALE ████\n████ 50%  ████</pre>` }));
    expect(r.findings).toEqual([]);
  });
});

describe('a QR code inside a PDF', () => {
  const pdf = (...objects: Uint8Array[]) => concat(latin1('%PDF-1.5\n'), ...objects, latin1('\n%%EOF\n'));
  const imageObject = (dict: string, data: Uint8Array) =>
    concat(latin1(`7 0 obj\n<< /Type /XObject /Subtype /Image ${dict} /Length ${data.length} >>\nstream\n`), data, latin1('\nendstream\nendobj\n'));
  const code = qrPixels(URL_A, 4);
  const gray = Uint8Array.from({ length: code.width * code.height }, (_, i) => code.data[i * 4]);

  it('is read from a picture stored as plain pixel data', async () => {
    const r = await analyze(makeEmail({ attachments: [file('notice.pdf', pdf(imageObject(`/Width ${code.width} /Height ${code.height} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode`, zlibSync(gray))))] }));
    expect(r.findings.find((f) => f.id === 'qr-link')?.subject).toBe('notice.pdf');
    expect(r.links.some((l) => l.text === '(QR code in notice.pdf)' && l.url === URL_A)).toBe(true);
  });
  it('is read from colour pixel data saved with row filtering', async () => {
    const rows: number[] = [];
    for (let y = 0; y < code.height; y++) {
      rows.push(1); // PNG "Sub" filter
      for (let x = 0; x < code.width; x++) {
        for (let ch = 0; ch < 3; ch++) {
          const v = code.data[(y * code.width + x) * 4];
          const left = x === 0 ? 0 : code.data[(y * code.width + x - 1) * 4];
          rows.push((v - left) & 0xff);
        }
      }
    }
    const dict = `/Width ${code.width} /Height ${code.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 3 /Columns ${code.width} >>`;
    const r = await analyze(makeEmail({ attachments: [file('notice.pdf', pdf(imageObject(dict, zlibSync(Uint8Array.from(rows)))))] }));
    expect(ids(r.findings)).toContain('qr-link');
  });
  it('is read from one-bit black and white pixel data', async () => {
    const rowBytes = Math.ceil(code.width / 8);
    const bits = new Uint8Array(rowBytes * code.height);
    for (let y = 0; y < code.height; y++) for (let x = 0; x < code.width; x++) if (code.data[(y * code.width + x) * 4] > 127) bits[y * rowBytes + (x >> 3)] |= 0x80 >> (x & 7);
    const dict = `/Width ${code.width} /Height ${code.height} /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /FlateDecode`;
    const r = await analyze(makeEmail({ attachments: [file('notice.pdf', pdf(imageObject(dict, zlibSync(bits))))] }));
    expect(ids(r.findings)).toContain('qr-link');
  });
  it('is read from a JPEG stored in the PDF', async () => {
    const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 0xff, 0xd9]);
    const seen: number[] = [];
    const decoder: DecodeImage = async (bytes) => { seen.push(bytes[0], bytes[1]); return code; };
    const r = await analyze(makeEmail({ attachments: [file('notice.pdf', pdf(imageObject('/Width 200 /Height 200 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode', jpeg)))] }), { decodeImage: decoder });
    expect(seen).toEqual([0xff, 0xd8]);
    expect(ids(r.findings)).toContain('qr-link');
  });
  it('copes with a picture whose stated size does not match its data', async () => {
    const dict = '/Width 4000 /Height 4000 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode';
    const r = await analyze(makeEmail({ attachments: [file('notice.pdf', pdf(imageObject(dict, zlibSync(gray))))] }));
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
});

describe('an animated picture', () => {
  it('is checked frame by frame', async () => {
    const decoder: DecodeImage = async () => [blankPixels(120, 120), qrPixels(URL_A)];
    const r = await analyze(makeEmail({ attachments: [file('anim.gif', latin1('GIF89a..........'))] }), { decodeImage: decoder });
    expect(ids(r.findings)).toContain('qr-link');
  });
});

describe('pictures the email loads from the internet', () => {
  it('are reported as not scanned, since the panel never fetches anything', async () => {
    const html = '<img src="https://cdn.example.net/a.png"><img src="https://cdn.example.net/b.png"><img src="cid:local">';
    const r = await analyze(makeEmail({ bodyHtml: html }));
    expect(r.notChecked).toEqual([{ subject: 'Pictures in the email', reason: '2 pictures are stored on the internet, not in the email. Mail Check never downloads anything, so it could not look at them. If one of them is a QR code, it was not read.' }]);
    expect(r.findings).toEqual([]);
  });
  it('says nothing about tiny tracking pixels', async () => {
    const r = await analyze(makeEmail({ bodyHtml: '<img src="https://t.example.net/o.gif" width="1" height="1">' }));
    expect(r.notChecked).toEqual([]);
  });
});

describe('the time allowed for scanning pictures', () => {
  it('stops scanning and says so once it is used up', async () => {
    const decoder: DecodeImage = async () => qrPixels(URL_A);
    const r = await analyze(makeEmail({ attachments: [file('a.png', Uint8Array.from([...PNG, 1]))] }), { decodeImage: decoder, qrBudgetMs: 0 });
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual([{ subject: 'a.png', reason: 'Scanning pictures for QR codes took too long, so not all of them were scanned.' }]);
  });
});
