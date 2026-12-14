import { readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { strToU8, zipSync } from 'fflate';
import { analyze, type DecodeImage } from '../src/analyze';
import type { AttachmentInput } from '../src/types';
import { ids, makeEmail } from './helpers';
import { blankPixels, qrMatrix, qrPixels } from './helpers-qr';

const file = (name: string, bytes: Uint8Array): AttachmentInput => ({ name, size: bytes.length, isInline: false, kind: 'file', bytes });
const latin1 = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));
const utf16 = (text: string) => Uint8Array.from([...text].flatMap((c) => [c.charCodeAt(0), 0]));
const join = (...parts: (Uint8Array | number[])[]) => Uint8Array.from(parts.flatMap((p) => [...p]));

const QR_URL = 'http://192.0.2.7/login';
const OLE = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const padding = (n: number) => new Uint8Array(n).fill(0x20);

/** A structurally complete PNG stand-in. Its "width" says which picture it holds: 1 is the QR code. */
const png = (kind: number) =>
  join(PNG_SIG, [0, 0, 0, 13], latin1('IHDR'), [0, 0, 0, kind, 0, 0, 0, 1, 8, 0, 0, 0, 0], [1, 2, 3, 4], [0, 0, 0, 0], latin1('IEND'), [0xae, 0x42, 0x60, 0x82]);
/** A structurally complete JPEG stand-in; the byte after the signature block says which picture it holds. */
const jpeg = (kind: number) =>
  join([0xff, 0xd8, 0xff, 0xe0, 0, 5, kind, 0, 0], [0xff, 0xda, 0, 3, 0], [1, 2, 0xff, 0, 3], [0xff, 0xd9]);
/** Any other picture format: the last byte says which picture it holds. */
const decoder: DecodeImage = async (bytes) => {
  const isPng = PNG_SIG.every((b, i) => bytes[i] === b);
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8;
  const kind = isPng ? (bytes.length === 45 ? bytes[19] : -1) : isJpeg ? (bytes.length === 21 ? bytes[6] : -1) : bytes[bytes.length - 1];
  if (kind === -1) throw new Error('picture was not carved out whole');
  return kind === 1 ? qrPixels(QR_URL) : blankPixels(60, 60);
};
const run = (attachments: AttachmentInput[], withDecoder = true) =>
  analyze(makeEmail({ attachments }), withDecoder ? { decodeImage: decoder } : {});

const TYPES = strToU8('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>');
const rels = (...items: string[]) =>
  strToU8(`<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${items.join('')}</Relationships>`);
const hyperlink = (id: string, target: string, external = true) =>
  `<Relationship Id="${id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="${target}"${external ? ' TargetMode="External"' : ''}/>`;
const docx = (extra: Record<string, Uint8Array>) =>
  zipSync({ '[Content_Types].xml': TYPES, 'word/document.xml': strToU8('<w:document><w:body/></w:document>'), ...extra });

describe('links inside Office documents', () => {
  it('checks a link in a Word document and lists where it goes', async () => {
    const r = await run([file('invoice.docx', docx({ 'word/_rels/document.xml.rels': rels(hyperlink('rId1', 'http://192.0.2.7/pay?a=1&amp;b=2')) }))]);
    const finding = r.findings.find((f) => f.id === 'link-ip');
    expect(finding?.subject).toBe('invoice.docx');
    expect(finding?.area).toBe('attachment');
    expect(r.links).toEqual([{ text: '(link inside invoice.docx)', url: 'http://192.0.2.7/pay?a=1&b=2', host: '192.0.2.7' }]);
  });
  it('lists an ordinary link without raising anything', async () => {
    const r = await run([file('notes.docx', docx({ 'word/_rels/document.xml.rels': rels(hyperlink('rId1', 'https://www.example.org/help')) }))]);
    expect(r.findings).toEqual([]);
    expect(r.domains).toContain('example.org');
    expect(r.links.map((l) => l.text)).toEqual(['(link inside notes.docx)']);
  });
  it('ignores bookmarks inside the document and things that are not links', async () => {
    const r = await run([
      file('notes.docx', docx({
        'word/_rels/document.xml.rels': rels(
          hyperlink('rId1', '#section2', false),
          '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/>',
          hyperlink('rId3', 'mailto:someone@example.org'),
        ),
      })),
    ]);
    expect(r.links).toEqual([]);
    expect(r.findings).toEqual([]);
  });
  it('reads links on PowerPoint slides and Excel sheets', async () => {
    const r = await run([
      file('deck.pptx', zipSync({ '[Content_Types].xml': TYPES, 'ppt/slides/_rels/slide1.xml.rels': rels(hyperlink('rId1', 'http://192.0.2.7/slide')) })),
      file('book.xlsx', zipSync({ '[Content_Types].xml': TYPES, 'xl/worksheets/_rels/sheet1.xml.rels': rels(hyperlink('rId1', 'http://192.0.2.8/sheet')) })),
    ]);
    expect(r.links.map((l) => l.url)).toEqual(['http://192.0.2.7/slide', 'http://192.0.2.8/sheet']);
  });
  it('reads a link written as a field or a formula', async () => {
    const field =
      '<w:document><w:body><w:p><w:r><w:instrText xml:space="preserve"> HYPERLINK </w:instrText></w:r>' +
      '<w:r><w:instrText>"http://192.0.2.7/field"</w:instrText></w:r></w:p></w:body></w:document>';
    const sheet = '<worksheet><sheetData><row><c><f>HYPERLINK(&quot;http://192.0.2.8/formula&quot;,&quot;Open&quot;)</f></c></row></sheetData></worksheet>';
    const r = await run([
      file('a.docx', zipSync({ '[Content_Types].xml': TYPES, 'word/document.xml': strToU8(field) })),
      file('b.xlsx', zipSync({ '[Content_Types].xml': TYPES, 'xl/worksheets/sheet1.xml': strToU8(sheet) })),
    ]);
    expect(r.links.map((l) => l.url)).toEqual(['http://192.0.2.7/field', 'http://192.0.2.8/formula']);
  });
  it('lists each address once and folds a long list', async () => {
    const many = Array.from({ length: 30 }, (_, i) => hyperlink(`rId${i}`, `https://www.example.org/page${i}`));
    const r = await run([file('long.docx', docx({ 'word/_rels/document.xml.rels': rels(...many, hyperlink('rIdX', 'https://www.example.org/page0')) }))]);
    const last = r.links[r.links.length - 1];
    expect(last.text).toMatch(/^\(and \d+ more links inside long\.docx\)$/);
    expect(r.links.length).toBeLessThan(30);
  });
  it('reads links in an older Word, Excel or PowerPoint file', async () => {
    const doc = join(OLE, padding(600), latin1('\x13 HYPERLINK "http://192.0.2.7/old" \x14Click here\x15'), padding(50), utf16('https://bit.ly/abc'), [0, 0], padding(20));
    const r = await run([file('old.doc', doc)]);
    expect(r.links.map((l) => l.url).sort()).toEqual(['http://192.0.2.7/old', 'https://bit.ly/abc']);
    expect(ids(r.findings)).toEqual(expect.arrayContaining(['link-ip', 'link-shortener']));
    expect(r.links[0].text).toBe('(link inside old.doc)');
  });
  it('leaves out the format addresses every Office file carries', async () => {
    const doc = join(OLE, padding(600), latin1('http://schemas.microsoft.com/office/2006/metadata http://www.w3.org/2001/XMLSchema http://purl.org/dc/elements/1.1/'));
    const r = await run([file('old.xls', doc)]);
    expect(r.links).toEqual([]);
  });
  it('reads links in a rich-text file', async () => {
    const rtf = latin1('{\\rtf1 {\\field{\\*\\fldinst{HYPERLINK "http://192.0.2.7/rtf"}}{\\fldrslt{Open}}}}');
    const r = await run([file('letter.rtf', rtf)]);
    expect(r.links).toEqual([{ text: '(link inside letter.rtf)', url: 'http://192.0.2.7/rtf', host: '192.0.2.7' }]);
    expect(ids(r.findings)).toContain('link-ip');
  });
});

describe('QR codes in older documents', () => {
  it('finds a QR picture stored inside an older Word file', async () => {
    const r = await run([file('old.doc', join(OLE, padding(700), png(1), padding(300)))]);
    expect(r.findings.find((f) => f.id === 'qr-link')?.subject).toBe('old.doc');
    expect(r.links).toEqual([{ text: '(QR code in old.doc)', url: QR_URL, host: '192.0.2.7' }]);
  });
  it('finds a JPEG QR picture too, past an ordinary picture', async () => {
    const r = await run([file('old.ppt', join(OLE, padding(700), png(0), padding(40), jpeg(1), padding(300)))]);
    expect(ids(r.findings)).toContain('qr-link');
  });
  it('reports nothing for an older file with ordinary pictures', async () => {
    const r = await run([file('old.xls', join(OLE, padding(700), png(0), jpeg(0), padding(300)))]);
    expect(r.findings).toEqual([]);
  });
  it('copes with a picture that is cut short', async () => {
    const r = await run([file('old.doc', join(OLE, padding(700), png(1).subarray(0, 30)))]);
    expect(r.findings).toEqual([]);
  });
  it('finds a QR picture inside a rich-text file', async () => {
    const hex = [...png(1)].map((b) => b.toString(16).padStart(2, '0')).join('').replace(/(.{40})/g, '$1\r\n');
    const rtf = latin1(`{\\rtf1 Hello {\\pict\\pngblip\\picw100\\pich100\\picwgoal1500\\pichgoal1500 ${hex}} bye}`);
    const r = await run([file('letter.rtf', rtf)]);
    expect(r.links).toEqual([{ text: '(QR code in letter.rtf)', url: QR_URL, host: '192.0.2.7' }]);
  });
});

describe('QR codes in more picture formats', () => {
  const bmp = (kind: number) => join(latin1('BM'), [70, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0], padding(40), [kind]);
  const webp = (kind: number) => join(latin1('RIFF'), [20, 0, 0, 0], latin1('WEBPVP8 '), padding(8), [kind]);

  it('scans BMP and WebP pictures', async () => {
    const r = await run([file('a.bmp', bmp(1)), file('b.webp', webp(1))]);
    expect(r.findings.filter((f) => f.id === 'qr-link').map((f) => f.subject)).toEqual(['a.bmp', 'b.webp']);
  });
  it('does not take a text file starting with BM for a picture', async () => {
    const r = await run([file('notes.txt', latin1('BMW service schedule for the year ahead, mileage and dates.'))]);
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
  it('scans BMP and WebP pictures stored in a Word document', async () => {
    const r = await run([file('a.docx', docx({ 'word/media/image1.bmp': bmp(0), 'word/media/image2.webp': webp(1) }))]);
    expect(ids(r.findings)).toContain('qr-link');
  });

  const fixture = (name: string) => new Uint8Array(readFileSync(`tests/fixtures/${name}`));
  it.each(['qr-plain.tif', 'qr-lzw.tif', 'qr-deflate.tif', 'qr-packbits.tif', 'qr-1bit.tif', 'qr-rgb-lzw.tif', 'qr-noisy-lzw.tif'])(
    'reads a QR code in a TIFF picture (%s) without the browser decoder',
    async (name) => {
      const r = await run([file(name, fixture(name))], false);
      expect(r.links).toEqual([{ text: `(QR code in ${name})`, url: 'http://192.0.2.7/qr-test', host: '192.0.2.7' }]);
    },
  );
  it('stays quiet about a TIFF it cannot decode, or a broken one', async () => {
    const whole = fixture('qr-lzw.tif');
    const r = await run([file('fax.tif', fixture('qr-fax.tif')), file('cut.tif', whole.subarray(0, 300)), file('junk.tif', join(latin1('II*\0'), [255, 255, 255, 127]))], false);
    expect(r.findings).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
  it('reads a TIFF stored in a Word document', async () => {
    const r = await run([file('a.docx', docx({ 'word/media/image1.tiff': fixture('qr-lzw.tif') }))], false);
    expect(ids(r.findings)).toContain('qr-link');
  });
});

/** Rectangles for the dark squares of a QR code, merged along each row, in units of one square. */
function darkRuns(text: string): { x: number; y: number; w: number }[] {
  const runs: { x: number; y: number; w: number }[] = [];
  qrMatrix(text).forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (!row[x]) continue;
      let w = 1;
      while (row[x + w]) w++;
      runs.push({ x, y, w });
      x += w;
    }
  });
  return runs;
}

describe('QR codes drawn as shapes in an SVG picture', () => {
  const svg = (inner: string) => strToU8(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 200 200">${inner}</svg>`);
  const expectQr = (r: Awaited<ReturnType<typeof run>>, name: string) =>
    expect(r.links).toEqual([{ text: `(QR code in ${name})`, url: QR_URL, host: '192.0.2.7' }]);

  it('reads a code drawn as one rectangle per run of squares', async () => {
    const rects = darkRuns(QR_URL).map((s) => `<rect x="${10 + s.x * 5}" y="${10 + s.y * 5}" width="${s.w * 5}" height="5"/>`).join('');
    const r = await run([file('code.svg', svg(`<rect width="200" height="200" fill="#ffffff"/>${rects}`))], false);
    expectQr(r, 'code.svg');
    expect(r.findings.find((f) => f.id === 'qr-link')?.subject).toBe('code.svg');
  });
  it('reads a code drawn as a single path', async () => {
    const d = darkRuns(QR_URL).map((s) => `M${s.x} ${s.y}h${s.w}v1h-${s.w}z`).join('');
    const r = await run([file('code.svg', svg(`<g transform="translate(20 20) scale(4)"><path fill="rgb(0,0,0)" d="${d}"/></g>`))], false);
    expectQr(r, 'code.svg');
  });
  it('reads a code drawn by repeating one square', async () => {
    const uses = qrMatrix(QR_URL).flatMap((row, y) => row.map((dark, x) => (dark ? `<use x="${x * 3}" y="${y * 3}" xlink:href="#m"/>` : ''))).join('');
    const r = await run([file('code.svg', svg(`<defs><rect id="m" width="3" height="3" style="fill:#000"/></defs>${uses}`))], false);
    expectQr(r, 'code.svg');
  });
  it('reads a code written by a common QR library', async () => {
    const r = await run([file('gen.svg', new Uint8Array(readFileSync('tests/fixtures/vector-qr.svg')))], false);
    expect(r.links).toEqual([{ text: '(QR code in gen.svg)', url: 'http://192.0.2.7/svg-test', host: '192.0.2.7' }]);
  });
  it('ignores squares that are not drawn', async () => {
    const rects = darkRuns(QR_URL).map((s) => `<rect x="${s.x}" y="${s.y}" width="${s.w}" height="1" fill="none"/>`).join('');
    const r = await run([file('code.svg', svg(rects))], false);
    expect(ids(r.findings)).not.toContain('qr-link');
  });
  it('reads a picture stored inside the SVG', async () => {
    const data = Buffer.from(png(1)).toString('base64');
    const r = await run([file('wrapped.svg', svg(`<image width="100" height="100" xlink:href="data:image/png;base64,${data}"/>`))]);
    expectQr(r, 'wrapped.svg');
  });
  it('raises nothing extra for an ordinary drawing', async () => {
    const r = await run([file('logo.svg', svg('<rect x="5" y="5" width="50" height="20" fill="#003366"/><path d="M0 0L10 10L0 10z"/><circle cx="50" cy="50" r="20"/>'))], false);
    expect(ids(r.findings)).toEqual(['type-html']);
  });
  it('reads an SVG picture stored in a Word document', async () => {
    const d = darkRuns(QR_URL).map((s) => `M${s.x} ${s.y}h${s.w}v1h-${s.w}z`).join('');
    const r = await run([file('a.docx', docx({ 'word/media/image1.svg': svg(`<path d="${d}"/>`) }))], false);
    expect(ids(r.findings)).toContain('qr-link');
  });
});

describe('QR codes drawn as shapes in a PDF', () => {
  const pdf = (content: Uint8Array, dict: string) =>
    join(
      latin1('%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n' +
        '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>\nendobj\n' +
        `4 0 obj\n<< /Length ${content.length}${dict} >>\nstream\n`),
      content,
      latin1('\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'),
    );
  /** Page drawing: a title, then one filled rectangle per run of squares. PDF pages count upwards from the bottom. */
  const drawing = (perShapeFill: boolean) => {
    const runs = darkRuns(QR_URL);
    const size = qrMatrix(QR_URL).length;
    const rects = runs.map((s) => `${s.x * 3} ${(size - 1 - s.y) * 3} ${s.w * 3} 3 re${perShapeFill ? ' f' : ''}`).join('\n');
    return latin1(`BT /F1 12 Tf 72 780 Td (Scan (the) code re f) Tj ET\nq 1 0 0 1 200 400 cm 0 g\n${rects}\n${perShapeFill ? '' : 'f\n'}Q\n`);
  };
  const expectQr = (r: Awaited<ReturnType<typeof run>>) => expect(r.links).toEqual([{ text: '(QR code in notice.pdf)', url: QR_URL, host: '192.0.2.7' }]);

  it('reads a code drawn as filled rectangles', async () => {
    expectQr(await run([file('notice.pdf', pdf(drawing(true), ''))], false));
  });
  it('reads it when the page drawing is compressed', async () => {
    expectQr(await run([file('notice.pdf', pdf(new Uint8Array(deflateSync(drawing(false))), ' /Filter /FlateDecode'))], false));
  });
  it('reads a code in a PDF made by a common PDF library, with its usual two-layer packing', async () => {
    const bytes = new Uint8Array(readFileSync('tests/fixtures/vector-qr-reportlab.pdf'));
    const r = await run([file('parcel.pdf', bytes)], false);
    expect(r.links).toEqual([{ text: '(QR code in parcel.pdf)', url: 'http://192.0.2.7/reportlab-test', host: '192.0.2.7' }]);
  });
  it('ignores squares drawn in white', async () => {
    const white = latin1(new TextDecoder('latin1').decode(drawing(true)).replace('0 g', '1 1 1 rg'));
    const r = await run([file('notice.pdf', pdf(white, ''))], false);
    expect(r.findings).toEqual([]);
  });
  it('raises nothing for a page with a few ordinary boxes', async () => {
    const r = await run([file('form.pdf', pdf(latin1('0 g 50 50 200 1 re f 50 100 200 1 re f 50 50 1 50 re f 0.9 g 60 60 100 30 re f'), ''))], false);
    expect(r.findings).toEqual([]);
  });
});

describe('links written inside plain text files', () => {
  it('checks and lists links in a text file', async () => {
    const r = await run([file('notes.txt', strToU8('Minutes are at https://www.example.org/minutes.\nPay here: http://192.0.2.7/pay (today)\n'))]);
    expect(r.links).toEqual([
      { text: '(link inside notes.txt)', url: 'https://www.example.org/minutes', host: 'www.example.org' },
      { text: '(link inside notes.txt)', url: 'http://192.0.2.7/pay', host: '192.0.2.7' },
    ]);
    const finding = r.findings.find((f) => f.id === 'link-ip');
    expect(finding?.subject).toBe('notes.txt');
    expect(finding?.area).toBe('attachment');
  });
  it('reads links in a spreadsheet export, including one written without http', async () => {
    const r = await run([file('orders.csv', strToU8('name,site\r\nAlex,"http://192.0.2.7/a"\r\nSam,www.example.org/shop\r\n'))]);
    expect(r.links.map((l) => l.url)).toEqual(['http://192.0.2.7/a', 'http://www.example.org/shop']);
  });
  it('reads a text file saved in the two-byte encoding Windows uses', async () => {
    const r = await run([file('unicode.txt', join([0xff, 0xfe], utf16('See http://192.0.2.7/wide now')))]);
    expect(r.links.map((l) => l.url)).toEqual(['http://192.0.2.7/wide']);
  });
  it('reads other text types and text files with no ending', async () => {
    const r = await run([
      file('README.md', strToU8('[docs](http://192.0.2.7/md)')),
      file('data.json', strToU8('{"callback":"http://192.0.2.8/json"}')),
      file('README', strToU8('Visit http://192.0.2.9/plain')),
    ]);
    expect(r.links.map((l) => l.url)).toEqual(['http://192.0.2.7/md', 'http://192.0.2.8/json', 'http://192.0.2.9/plain']);
  });
  it('lists each address once and folds a long list', async () => {
    const lines = Array.from({ length: 40 }, (_, i) => `https://www.example.org/p${i}`).join('\n') + '\nhttps://www.example.org/p0\n';
    const r = await run([file('many.txt', strToU8(lines))]);
    expect(r.links[r.links.length - 1].text).toBe('(and 20 more links inside many.txt)');
  });
  it('raises nothing for a text file with no links, or a media file', async () => {
    const r = await run([file('notes.txt', strToU8('Nothing to see. Version 2.0 of file.txt, cost 3.50')), file('clip.mp3', Uint8Array.from([0x49, 0x44, 0x33, 4, 0, 0, 0, 0]))]);
    expect(r.findings).toEqual([]);
    expect(r.links).toEqual([]);
    expect(r.notChecked).toEqual([]);
  });
});

describe('file-sharing links inside a document', () => {
  const pdf = (url: string) =>
    latin1(`%PDF-1.5\n1 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (${url}) >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n`);
  const REASON = 'Has a link to a file-sharing or form service (1drv.ms). Whatever is stored there was not checked.';

  it('marks a PDF that links to a file-sharing service as suspicious', async () => {
    const r = await run([file('remittance.pdf', pdf('https://1drv.ms/b/c/abc123'))]);
    expect(r.findings).toEqual([{ id: 'link-file-share', severity: 'suspicious', area: 'attachment', subject: 'remittance.pdf', reason: REASON }]);
    expect(r.verdict).toBe('suspicious');
  });
  it('marks a Word document that links to a file-sharing service as suspicious', async () => {
    const r = await run([file('remittance.docx', docx({ 'word/_rels/document.xml.rels': rels(hyperlink('rId1', 'https://1drv.ms/b/c/abc123')) }))]);
    expect(r.findings).toEqual([{ id: 'link-file-share', severity: 'suspicious', area: 'attachment', subject: 'remittance.docx', reason: REASON }]);
  });
  it('still treats the same link in the email itself as a note', async () => {
    const r = await analyze(makeEmail({ bodyHtml: '<a href="https://1drv.ms/b/c/abc123">remittance.pdf</a>' }));
    expect(r.findings.map((f) => [f.id, f.severity])).toEqual([['link-file-share', 'info']]);
  });
});
