// Builds harmless files that trigger each attachment check, for testing the
// add-in on real email. None of them contains working code of any kind.
// Usage: node scripts/make-test-kit.mjs [output-folder]
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { strToU8, zipSync } from 'fflate';
import qrcode from 'qrcode-generator';

const out = process.argv[2] ?? 'test-kit';
mkdirSync(out, { recursive: true });
const write = (name, bytes) => writeFileSync(join(out, name), bytes);

const types = strToU8('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>');
const doc = strToU8('<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>');

// 1. "Macro that runs automatically": a placeholder file with the marker text only. Not a real macro.
write('1-macro-test.docm', zipSync({
  '[Content_Types].xml': types,
  'word/document.xml': doc,
  'word/vbaProject.bin': strToU8('MAIL CHECK TEST FILE. Marker only: Document_Open. This is not a macro.'),
}));

// 2. "Loads content from the internet": points at a reserved address that can never exist.
write('2-remote-template-test.docx', zipSync({
  '[Content_Types].xml': types,
  'word/document.xml': doc,
  'word/_rels/settings.xml.rels': strToU8(
    '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" ' +
    'Target="https://mail-check-test.invalid/template.dotm" TargetMode="External"/></Relationships>'),
}));

// 3. "PDF contains script": the script names appear, but the script itself is empty.
write('3-script-test.pdf', strToU8(
  '%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >>\nendobj\n' +
  '2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n' +
  '3 0 obj\n<< /S /JavaScript /JS () >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'));

// 4. "Program disguised as a picture": the two-byte program signature followed by plain text. Cannot run.
write('4-disguised-test.jpg', Uint8Array.from([0x4d, 0x5a, ...strToU8(' MAIL CHECK TEST FILE. Not a program.')]));

// 5. "Name says PDF, content is something else".
write('5-mismatch-test.pdf', zipSync({ 'readme.txt': strToU8('MAIL CHECK TEST FILE.') }));

// 6. "Archive contains a dangerous file" and "archive inside an archive". The .js file is a comment only.
write('6-archive-test.zip', zipSync({
  'invoice.pdf.js': strToU8('// MAIL CHECK TEST FILE. This script does nothing.\n'),
  'inner.zip': zipSync({ 'readme.txt': strToU8('MAIL CHECK TEST FILE.') }),
}));

// 7. A clean control: should produce no findings.
write('7-clean-control.pdf', strToU8(
  '%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n' +
  '2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'));

// 8. A QR code that leads to a reserved test address. Should be read and flagged.
function qrPng(text, scale = 8, margin = 4) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const size = (n + margin * 2) * scale;
  const rows = Buffer.alloc((size + 1) * size, 255);
  for (let y = 0; y < size; y++) {
    rows[y * (size + 1)] = 0;
    for (let x = 0; x < size; x++) {
      const r = Math.floor(y / scale) - margin;
      const c = Math.floor(x / scale) - margin;
      if (r >= 0 && c >= 0 && r < n && c < n && qr.isDark(r, c)) rows[y * (size + 1) + 1 + x] = 0;
    }
  }
  const crcTable = Array.from({ length: 256 }, (_, i) => {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (buf) => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const body = Buffer.concat([Buffer.from(type), data]);
    const out = Buffer.alloc(8 + data.length + 4);
    out.writeUInt32BE(data.length, 0);
    body.copy(out, 4);
    out.writeUInt32BE(crc(body), 8 + data.length);
    return out;
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8; // bit depth
  header[9] = 0; // greyscale
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', header), chunk('IDAT', deflateSync(rows)), chunk('IEND', Buffer.alloc(0))]);
}
write('8-qr-test.png', qrPng('http://192.0.2.7/qr-test'));

// 9. An email attached to the email, carrying a bad link and the macro test file.
const b64 = (bytes) => Buffer.from(bytes).toString('base64').replace(/(.{76})/g, '$1\r\n');
write('9-attached-email-test.eml', strToU8(
  'From: Test Sender <test@mail-check-test.invalid>\r\nTo: you@example.com\r\nSubject: Mail Check nested test\r\nMIME-Version: 1.0\r\n' +
  'Content-Type: multipart/mixed; boundary="MAILCHECK"\r\n\r\n' +
  '--MAILCHECK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Nested test. <a href="http://192.0.2.7/nested">Pay now</a></p>\r\n' +
  '--MAILCHECK\r\nContent-Type: application/octet-stream; name="nested-macro-test.docm"\r\nContent-Disposition: attachment; filename="nested-macro-test.docm"\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
  b64(zipSync({ '[Content_Types].xml': types, 'word/document.xml': doc, 'word/vbaProject.bin': strToU8('MAIL CHECK TEST FILE. Marker only: Document_Open. This is not a macro.') })) +
  '\r\n--MAILCHECK--\r\n'));

// 10. A macro file inside a zip: files inside archives are opened and checked.
const macroPlaceholder = zipSync({ '[Content_Types].xml': types, 'word/document.xml': doc, 'word/vbaProject.bin': strToU8('MAIL CHECK TEST FILE. Marker only: Document_Open. This is not a macro.') });
write('10-zip-with-macro-test.zip', zipSync({ 'Invoice.docm': macroPlaceholder, 'readme.txt': strToU8('MAIL CHECK TEST FILE.') }));

// 11. The same, one zip deeper.
write('11-zip-in-zip-test.zip', zipSync({ 'documents.zip': zipSync({ 'Invoice.docm': macroPlaceholder }) }));

// 12. A zip marked as password-protected. Nothing in it is really encrypted; only the marker is set.
const locked = zipSync({ 'readme.txt': strToU8('MAIL CHECK TEST FILE.') });
locked[6] |= 1;
write('12-locked-test.zip', locked);

// 13. A calendar file with a link to a reserved test address.
write('13-calendar-test.ics', strToU8('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Mail Check//Test//EN\r\nBEGIN:VEVENT\r\nUID:mail-check-test-13\r\nDTSTAMP:20261214T090000Z\r\nDTSTART:20261220T100000Z\r\nSUMMARY:Mail Check test meeting\r\nDESCRIPTION:Join at http://192.0.2.7/meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n'));

// 14. An internet shortcut pointing at a reserved test address.
write('14-shortcut-test.url', strToU8('[InternetShortcut]\r\nURL=http://192.0.2.7/shortcut-test\r\n'));

// 15. A file named as a certificate. Placeholder text only.
write('15-certificate-test.cer', strToU8('MAIL CHECK TEST FILE. Not a certificate.'));

// 16. A binary Excel workbook with the macro marker.
write('16-macro-test.xlsb', zipSync({ '[Content_Types].xml': types, 'xl/workbook.bin': strToU8('MAIL CHECK TEST FILE.'), 'xl/vbaProject.bin': strToU8('MAIL CHECK TEST FILE. Marker only: Workbook_Open. This is not a macro.') }));

// 17. A Word document with a QR code picture inside it. Opens in Word; the code leads to a reserved test address.
const xml = (text) => strToU8('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + text);
write('17-qr-in-document-test.docx', zipSync({
  '[Content_Types].xml': xml('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
    '<Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>' +
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
  '_rels/.rels': xml('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'),
  'word/_rels/document.xml.rels': xml('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/></Relationships>'),
  'word/document.xml': xml('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ' +
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" ' +
    'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" ' +
    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" ' +
    'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>' +
    '<w:p><w:r><w:t>MAIL CHECK TEST FILE. Scan the code below to view your document.</w:t></w:r></w:p>' +
    '<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="1905000" cy="1905000"/>' +
    '<wp:docPr id="1" name="Picture 1"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">' +
    '<pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="image1.png"/><pic:cNvPicPr/></pic:nvPicPr>' +
    '<pic:blipFill><a:blip r:embed="rId1"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>' +
    '<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="1905000" cy="1905000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>' +
    '</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p></w:body></w:document>'),
  'word/media/image1.png': qrPng('http://192.0.2.7/qr-in-document'),
}));

// 18. A Word document with a clickable link to a reserved test address, and an ordinary link.
write('18-link-in-document-test.docx', zipSync({
  '[Content_Types].xml': xml('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
    '<Default Extension="xml" ContentType="application/xml"/>' +
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
  '_rels/.rels': xml('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'),
  'word/_rels/document.xml.rels': xml('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="http://192.0.2.7/document-link" TargetMode="External"/>' +
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://www.example.org/" TargetMode="External"/></Relationships>'),
  'word/document.xml': xml('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ' +
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>' +
    '<w:p><w:r><w:t xml:space="preserve">MAIL CHECK TEST FILE. </w:t></w:r><w:hyperlink r:id="rId1"><w:r><w:t>View your invoice</w:t></w:r></w:hyperlink>' +
    '<w:r><w:t xml:space="preserve"> or read </w:t></w:r><w:hyperlink r:id="rId2"><w:r><w:t>an ordinary page</w:t></w:r></w:hyperlink></w:p></w:body></w:document>'),
}));

// 19. A rich-text file with a link to a reserved test address.
write('19-link-test.rtf', strToU8('{\\rtf1\\ansi MAIL CHECK TEST FILE. {\\field{\\*\\fldinst{HYPERLINK "http://192.0.2.7/rtf-link"}}{\\fldrslt{View your invoice}}}}'));

// 20 and 21. A QR code drawn out of shapes instead of stored as a picture: as an SVG file, and on a PDF page.
function qrRuns(text) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const runs = [];
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      if (!qr.isDark(y, x)) continue;
      let w = 1;
      while (x + w < n && qr.isDark(y, x + w)) w++;
      runs.push({ x, y, w });
      x += w;
    }
  }
  return { runs, n };
}
{
  const { runs, n } = qrRuns('http://192.0.2.7/drawn-svg');
  const size = (n + 8) * 4;
  write('20-drawn-qr-test.svg', strToU8(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size * 2}" height="${size * 2}">` +
    `<rect width="${size}" height="${size}" fill="#ffffff"/><path fill="#000000" d="${runs.map((s) => `M${16 + s.x * 4} ${16 + s.y * 4}h${s.w * 4}v4h-${s.w * 4}z`).join('')}"/></svg>`));
}
{
  const { runs, n } = qrRuns('http://192.0.2.7/drawn-pdf');
  const content = `BT /F1 14 Tf 72 760 Td (MAIL CHECK TEST FILE. Scan the code below.) Tj ET\nq 1 0 0 1 72 500 cm 0 g\n` +
    runs.map((s) => `${s.x * 5} ${(n - 1 - s.y) * 5} ${s.w * 5} 5 re f`).join('\n') + '\nQ\n';
  write('21-drawn-qr-test.pdf', strToU8(
    '%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n' +
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n' +
    `4 0 obj\n<< /Length ${content.length} >>\nstream\n${content}endstream\nendobj\n` +
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'));
}

// 25. An older Excel workbook (.xls) that lists an old-style (Excel 4.0) macro sheet, hidden. The sheet itself is absent: only the listing is there.
{
  const rec = (id, data) => [id & 0xff, id >> 8, data.length & 0xff, data.length >> 8, ...data];
  const sheet = (name, type, hidden) => rec(0x85, [0, 0, 0, 0, hidden, type, name.length, 0, ...Buffer.from(name, 'latin1')]);
  const note = rec(0x31, [...Buffer.from('MAIL CHECK TEST FILE. ', 'latin1')]);
  const book = Buffer.from([...rec(0x809, [0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), ...Array.from({ length: 200 }, () => note).flat(), ...sheet('Sheet1', 0, 0), ...sheet('Macro1', 1, 2), ...rec(0x0a, [])]);
  const sectors = Math.ceil(book.length / 512);
  const file = Buffer.alloc(512 * (3 + sectors));
  Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(file);
  file.writeUInt16LE(0x3e, 24); file.writeUInt16LE(3, 26); file.writeUInt16LE(0xfffe, 28); file.writeUInt16LE(9, 30); file.writeUInt16LE(6, 32);
  file.writeUInt32LE(1, 44); file.writeUInt32LE(1, 48); file.writeUInt32LE(4096, 56); file.writeUInt32LE(0xfffffffe, 60); file.writeUInt32LE(0xfffffffe, 68);
  for (let i = 0; i < 109; i++) file.writeUInt32LE(i === 0 ? 0 : 0xffffffff, 76 + i * 4);
  for (let i = 0; i < 128; i++) file.writeUInt32LE(0xffffffff, 512 + i * 4);
  file.writeUInt32LE(0xfffffffd, 512); file.writeUInt32LE(0xfffffffe, 516);
  for (let i = 0; i < sectors; i++) file.writeUInt32LE(i === sectors - 1 ? 0xfffffffe : 3 + i, 512 + (2 + i) * 4);
  const entry = (at, name, type, start, size, child) => {
    file.write(name, at, 'utf16le'); file.writeUInt16LE((name.length + 1) * 2, at + 64); file[at + 66] = type; file[at + 67] = 1;
    file.writeUInt32LE(0xffffffff, at + 68); file.writeUInt32LE(0xffffffff, at + 72); file.writeUInt32LE(child, at + 76);
    file.writeUInt32LE(start, at + 116); file.writeUInt32LE(size, at + 120);
  };
  entry(1024, 'Root Entry', 5, 0xfffffffe, 0, 1);
  entry(1152, 'Workbook', 2, 2, book.length, 0xffffffff);
  book.copy(file, 1536);
  write('25-old-macro-sheet-test.xls', file);
}

// The test email body: every address is reserved for testing and leads nowhere.
write('test-email-body.html', strToU8(`<p>Mail Check test email. Every link below is a harmless test address.</p>
<ul>
<li><a href="http://192.0.2.7/login">https://www.mybank.com/login</a> (text shows a different site; numeric address)</li>
<li><a href="https://paypal.com@mail-check-test.invalid/">Sign in</a> (username trick)</li>
<li><a href="https://paypa1.invalid/">Account</a> (lookalike name)</li>
<li><a href="https://xn--80ak6aa92e.invalid/">Shop</a> (special characters)</li>
<li><a href="https://bit.ly/">Offer</a> (link shortener)</li>
<li><a href="https://www.example.org/">An ordinary link</a> (should not be flagged)</li>
</ul>`));

console.log(`Wrote test kit to ${out}`);
