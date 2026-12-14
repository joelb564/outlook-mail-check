import { describe, expect, it } from 'vitest';
import { checkFileType, extensionOf, sniffType } from '../src/checks/filetype';
import type { AttachmentInput } from '../src/types';
import { ids } from './helpers';

const enc = (s: string) => new TextEncoder().encode(s);
export const EXE = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]);
export const ZIP = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
export const OLE = new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0]);
export const PDF = enc('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
export const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0]);
export const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0]);
const LNK = new Uint8Array([0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0x00, 0, 0]);

const att = (name: string, bytes: Uint8Array, isInline = false): AttachmentInput => ({
  name,
  size: bytes.length,
  isInline,
  kind: 'file',
  bytes,
});
const run = (name: string, bytes: Uint8Array, isInline = false) => checkFileType(att(name, bytes, isInline));

describe('sniffType', () => {
  it('recognises file signatures', () => {
    expect(sniffType(EXE)).toBe('exe');
    expect(sniffType(ZIP)).toBe('zip');
    expect(sniffType(OLE)).toBe('ole');
    expect(sniffType(PDF)).toBe('pdf');
    expect(sniffType(PNG)).toBe('png');
    expect(sniffType(JPEG)).toBe('jpeg');
    expect(sniffType(enc('GIF89a....'))).toBe('gif');
    expect(sniffType(enc('{\\rtf1\\ansi'))).toBe('rtf');
    expect(sniffType(LNK)).toBe('lnk');
    expect(sniffType(enc('﻿  <!DOCTYPE html><html>'))).toBe('html');
    expect(sniffType(enc('<ScRiPt>x</script>'))).toBe('html');
  });
  it('recognises an ISO image by its marker at 0x8001', () => {
    const iso = new Uint8Array(0x8010);
    iso.set(enc('CD001'), 0x8001);
    expect(sniffType(iso)).toBe('iso');
  });
  it('is unknown for empty or unrecognised bytes', () => {
    expect(sniffType(new Uint8Array())).toBe('unknown');
    expect(sniffType(enc('hello world'))).toBe('unknown');
  });
});

describe('extensionOf', () => {
  it('is lowercase without the dot', () => {
    expect(extensionOf('Report.PDF')).toBe('pdf');
    expect(extensionOf('archive.tar.gz')).toBe('gz');
    expect(extensionOf('README')).toBe('');
  });
});

describe('checkFileType', () => {
  it('reports nothing for a genuine PDF', () => {
    expect(run('report.pdf', PDF)).toEqual([]);
  });
  it('reports nothing for an inline image', () => {
    expect(run('image001.png', PNG, true)).toEqual([]);
  });
  it('flags a dangerous extension as high', () => {
    expect(run('setup.exe', EXE).find((f) => f.id === 'type-dangerous')?.severity).toBe('high');
    expect(ids(run('run.ps1', enc('Get-Process')))).toContain('type-dangerous');
  });
  it('flags an HTML attachment as suspicious', () => {
    expect(run('invoice.html', enc('<html></html>')).find((f) => f.id === 'type-html')?.severity).toBe('suspicious');
  });
  it('flags a dangerous double extension as high', () => {
    expect(run('invoice.pdf.exe', EXE).find((f) => f.id === 'type-double-ext')?.severity).toBe('high');
  });
  it('does not flag harmless multi-dot names', () => {
    expect(run('report.v2.final.pdf', PDF)).toEqual([]);
  });
  it('flags a program disguised with a harmless extension as high', () => {
    expect(run('photo.jpg', EXE).find((f) => f.id === 'type-disguised-exe')?.severity).toBe('high');
    expect(ids(run('notes.txt', LNK))).toContain('type-disguised-exe');
  });
  it('flags content that contradicts the extension as suspicious', () => {
    expect(run('report.pdf', ZIP).find((f) => f.id === 'type-mismatch')?.severity).toBe('suspicious');
    expect(ids(run('photo.jpg', enc('<html><body></body></html>')))).toContain('type-mismatch');
  });
  it('does not report a mismatch for extensions it has no expectation for', () => {
    expect(run('data.bin', ZIP)).toEqual([]);
  });
  it('flags RTF dressed as a Word document', () => {
    expect(run('letter.doc', enc('{\\rtf1 x}')).find((f) => f.id === 'type-rtf')?.severity).toBe('suspicious');
  });
  it('does not throw on empty content', () => {
    expect(() => run('empty.pdf', new Uint8Array())).not.toThrow();
  });
});

describe('naming the real type of a disguised file', () => {
  const disguised = (name: string, head: number[]) => {
    const bytes = Uint8Array.from([...head, ...new Array(40).fill(0x20)]);
    return checkFileType({ name, size: bytes.length, isInline: false, kind: 'file', bytes }).find((f) => f.id === 'type-disguised-exe')?.reason;
  };
  it('says a disguised program is really an .exe file', () => {
    expect(disguised('Invoice.pdf', [0x4d, 0x5a])).toBe('This is really a Windows program (an .exe file), hidden behind a .pdf name.');
  });
  it('names the real ending for shortcuts, installer archives and notebooks too', () => {
    expect(disguised('photo.png', [0x4c, 0, 0, 0, 1, 0x14, 2, 0])).toContain('a Windows shortcut (a .lnk file), hidden behind a .png name');
    expect(disguised('notes.txt', [0x4d, 0x53, 0x43, 0x46])).toContain('a Windows installer archive (a .cab file)');
    expect(disguised('notes.docx', [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d])).toContain('a OneNote notebook (a .one file)');
  });
  it('still reads naturally when the file has no ending at all', () => {
    expect(disguised('Invoice', [0x4d, 0x5a])).toBe('This is really a Windows program (an .exe file), hidden behind an unmarked name.');
  });
});
