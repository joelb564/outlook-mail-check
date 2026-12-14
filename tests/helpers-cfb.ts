/** Builds a small but complete old-format Office container (the file format of .xls, .doc and .ppt) holding one stream. */
const END = 0xfffffffe;
const FREE = 0xffffffff;

function directoryEntry(name: string, type: number, start: number, size: number, child = FREE): Uint8Array {
  const entry = new Uint8Array(128);
  const view = new DataView(entry.buffer);
  [...name].forEach((c, i) => view.setUint16(i * 2, c.charCodeAt(0), true));
  view.setUint16(64, (name.length + 1) * 2, true);
  entry[66] = type;
  entry[67] = 1;
  view.setUint32(68, FREE, true);
  view.setUint32(72, FREE, true);
  view.setUint32(76, child, true);
  view.setUint32(116, start, true);
  view.setUint32(120, size, true);
  return entry;
}

export function cfb(streamName: string, content: Uint8Array): Uint8Array {
  const mini = content.length < 4096;
  const unit = mini ? 64 : 512;
  const padded = new Uint8Array(Math.max(512, Math.ceil(content.length / 512) * 512));
  padded.set(content);
  const dataSectors = padded.length / 512;
  // Sector 0: allocation table. 1: directory. Then (small streams only) the mini allocation table. Then the data.
  const firstData = mini ? 3 : 2;
  const file = new Uint8Array(512 * (1 + firstData + dataSectors));
  const view = new DataView(file.buffer);
  file.set([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
  view.setUint16(24, 0x3e, true);
  view.setUint16(26, 3, true);
  view.setUint16(28, 0xfffe, true);
  view.setUint16(30, 9, true);
  view.setUint16(32, 6, true);
  view.setUint32(44, 1, true); // allocation table sectors
  view.setUint32(48, 1, true); // directory starts at sector 1
  view.setUint32(56, 4096, true);
  view.setUint32(60, mini ? 2 : END, true);
  view.setUint32(64, mini ? 1 : 0, true);
  view.setUint32(68, END, true);
  for (let i = 0; i < 109; i++) view.setUint32(76 + i * 4, i === 0 ? 0 : FREE, true);

  const sector = (n: number) => 512 * (n + 1);
  const table = new DataView(file.buffer, sector(0), 512);
  for (let i = 0; i < 128; i++) table.setUint32(i * 4, FREE, true);
  table.setUint32(0, 0xfffffffd, true);
  table.setUint32(4, END, true);
  if (mini) table.setUint32(8, END, true);
  for (let i = 0; i < dataSectors; i++) table.setUint32((firstData + i) * 4, i === dataSectors - 1 ? END : firstData + i + 1, true);

  if (mini) {
    const miniTable = new DataView(file.buffer, sector(2), 512);
    const units = Math.ceil(content.length / unit);
    for (let i = 0; i < 128; i++) miniTable.setUint32(i * 4, i < units ? (i === units - 1 ? END : i + 1) : FREE, true);
  }
  file.set(directoryEntry('Root Entry', 5, mini ? firstData : END, mini ? padded.length : 0, 1), sector(1));
  file.set(directoryEntry(streamName, 2, mini ? 0 : firstData, content.length), sector(1) + 128);
  file.set(padded, sector(firstData));
  return file;
}

/** One record of an Excel workbook stream. */
export const record = (id: number, data: number[]): number[] => [id & 0xff, id >> 8, data.length & 0xff, data.length >> 8, ...data];
/** The record that lists one sheet: 0 = worksheet, 1 = old-style macro sheet. */
export const sheetRecord = (name: string, type: number, hidden = 0): number[] =>
  record(0x85, [0, 0, 0, 0, hidden, type, name.length, 0, ...[...name].map((c) => c.charCodeAt(0))]);
export const BOF = record(0x809, [0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
export const EOF = record(0x0a, []);
