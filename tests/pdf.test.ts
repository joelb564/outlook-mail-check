import { describe, expect, it } from 'vitest';
import { checkPdf } from '../src/checks/pdf';
import type { AttachmentInput } from '../src/types';
import { ids } from './helpers';

const pdf = (body: string, eof = true) => new TextEncoder().encode(`%PDF-1.4\n${body}\n${eof ? '%%EOF\n' : ''}`);
const run = (bytes: Uint8Array) =>
  checkPdf({ name: 'file.pdf', size: bytes.length, isInline: false, kind: 'file', bytes } as AttachmentInput);

describe('checkPdf', () => {
  it('reports nothing for a plain PDF', () => {
    expect(run(pdf('1 0 obj\n<< /Type /Catalog >>\nendobj'))).toEqual([]);
  });
  it('flags a launch action as high', () => {
    expect(run(pdf('<< /S /Launch /F (cmd.exe) >>')).find((f) => f.id === 'pdf-launch')?.severity).toBe('high');
  });
  it('flags JavaScript as suspicious', () => {
    expect(run(pdf('<< /S /JavaScript /JS (app.alert(1)) >>')).find((f) => f.id === 'pdf-javascript')?.severity).toBe('suspicious');
  });
  it('recognises the short /JS form on its own', () => {
    expect(ids(run(pdf('<< /JS(app.alert(1)) >>')))).toContain('pdf-javascript');
  });
  it('does not mistake /JSON for JavaScript', () => {
    expect(ids(run(pdf('<< /JSON 1 >>')))).not.toContain('pdf-javascript');
  });
  it('flags an automatic action only alongside script or launch', () => {
    expect(ids(run(pdf('<< /OpenAction 5 0 R >>')))).not.toContain('pdf-openaction');
    expect(ids(run(pdf('<< /OpenAction << /S /JavaScript /JS (x) >> >>')))).toContain('pdf-openaction');
    expect(ids(run(pdf('<< /AA << /O << /S /Launch >> >> >>')))).toContain('pdf-openaction');
  });
  it('flags an embedded file as suspicious', () => {
    expect(run(pdf('<< /Type /EmbeddedFile >>')).find((f) => f.id === 'pdf-embedded-file')?.severity).toBe('suspicious');
  });
  it('flags a PDF with no end marker as unreadable', () => {
    expect(run(pdf('1 0 obj', false)).find((f) => f.id === 'pdf-unreadable')?.severity).toBe('suspicious');
  });
});
