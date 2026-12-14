import { writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { checkOffice } from '../src/checks/office';
import { ids } from './helpers';
import { BOF, cfb, EOF, record, sheetRecord } from './helpers-cfb';

const run = (bytes: Uint8Array, name = 'book.xls') => checkOffice({ name, size: bytes.length, isInline: false, kind: 'file', bytes });
const filler = (n: number) => Array.from({ length: n }, () => record(0x31, [200, 0, 0, 0, 144, 1, 0, 0, 0, 0, 5, 0, 65, 114, 105, 97, 108])).flat();
const workbook = (records: number[], padTo = 0) => Uint8Array.from([...BOF, ...filler(Math.ceil(padTo / 21)), ...records, ...EOF]);

describe('old-style (Excel 4.0) macros in older Excel files', () => {
  it('flags a macro sheet as high risk', () => {
    const f = run(cfb('Workbook', workbook([...sheetRecord('Sheet1', 0), ...sheetRecord('Macro1', 1)], 5000)));
    const hit = f.find((x) => x.id === 'office-xlm-macro');
    expect(hit?.severity).toBe('high');
    expect(hit?.reason).toContain('old-style Excel macro sheet');
  });
  it('says when the macro sheet is hidden', () => {
    const f = run(cfb('Workbook', workbook([...sheetRecord('Sheet1', 0), ...sheetRecord('x', 1, 2)], 5000)));
    expect(f.find((x) => x.id === 'office-xlm-macro')?.reason).toContain('hidden');
  });
  it('finds it in a very small workbook, which is stored differently', () => {
    const bytes = cfb('Workbook', workbook([...sheetRecord('Macro1', 1)]));
    expect(ids(run(bytes))).toContain('office-xlm-macro');
  });
  it('finds it in the oldest workbook layout', () => {
    expect(ids(run(cfb('Book', workbook([...sheetRecord('Macro1', 1)], 5000))))).toContain('office-xlm-macro');
  });
  it('raises nothing for a workbook with ordinary sheets and charts', () => {
    expect(run(cfb('Workbook', workbook([...sheetRecord('Sheet1', 0), ...sheetRecord('Chart1', 2), ...sheetRecord('Hidden', 0, 1)], 5000)))).toEqual([]);
    expect(run(cfb('Workbook', workbook([...sheetRecord('Sheet1', 0)])))).toEqual([]);
  });
  it('is not fooled by sheet-like bytes outside the list of sheets', () => {
    const f = run(cfb('Workbook', Uint8Array.from([...BOF, ...sheetRecord('Sheet1', 0), ...EOF, ...sheetRecord('Macro1', 1)])));
    expect(f).toEqual([]);
  });
  it('says so when the workbook is locked and its sheets cannot be listed', () => {
    const f = run(cfb('Workbook', workbook([...record(0x2f, [1, 0, 1, 0, 1, 0, ...new Array(48).fill(7)]), ...sheetRecord('Sheet1', 0)], 5000)));
    expect(f.find((x) => x.id === 'office-encrypted')?.severity).toBe('suspicious');
  });
  it('copes with a damaged or cut-off file', () => {
    const whole = cfb('Workbook', workbook([...sheetRecord('Macro1', 1)], 5000));
    expect(() => run(whole.subarray(0, 700))).not.toThrow();
    expect(() => run(whole.subarray(0, 2000))).not.toThrow();
    const looped = Uint8Array.from(whole);
    new DataView(looped.buffer).setUint32(512 + 8, 2, true); // a storage chain that points back at itself
    expect(() => run(looped)).not.toThrow();
  });
  it('writes sample files for checking the test builder against another reader', () => {
    if (!process.env.CFB_DUMP) return;
    writeFileSync(`${process.env.CFB_DUMP}/big.xls`, cfb('Workbook', workbook([...sheetRecord('Macro1', 1)], 5000)));
    writeFileSync(`${process.env.CFB_DUMP}/small.xls`, cfb('Workbook', workbook([...sheetRecord('Macro1', 1)])));
  });
});
