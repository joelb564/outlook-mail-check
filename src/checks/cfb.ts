/**
 * Reads one named part out of an old-format Office file (.xls, .doc, .ppt).
 * These files are a small filing system: fixed-size blocks, a table saying
 * which block follows which, and a directory of named parts. Everything is
 * read as data, with limits so a damaged or hostile file cannot loop forever.
 */

const END_OF_CHAIN = 0xfffffffe;
const MAX_CHAIN = 200_000;
const MAX_STREAM_BYTES = 30 * 1024 * 1024;

export function readOleStream(bytes: Uint8Array, names: string[]): Uint8Array | null {
  try {
    return read(bytes, names.map((n) => n.toLowerCase()));
  } catch {
    return null;
  }
}

function read(bytes: Uint8Array, names: string[]): Uint8Array | null {
  if (bytes.length < 512) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u32 = (at: number) => view.getUint32(at, true);
  const sectorSize = 1 << view.getUint16(30, true);
  const miniSize = 1 << view.getUint16(32, true);
  if (sectorSize !== 512 && sectorSize !== 4096) return null;
  const sectorAt = (n: number) => (n + 1) * sectorSize;
  const perSector = sectorSize / 4;

  // The list of blocks that hold the allocation table: 109 in the header, more chained after it.
  const tableSectors: number[] = [];
  for (let i = 0; i < 109; i++) {
    const s = u32(76 + i * 4);
    if (s < END_OF_CHAIN - 2) tableSectors.push(s);
  }
  for (let next = u32(68), guard = 0; next < END_OF_CHAIN - 2 && guard < 1000; guard++) {
    const at = sectorAt(next);
    for (let i = 0; i < perSector - 1; i++) {
      const s = u32(at + i * 4);
      if (s < END_OF_CHAIN - 2) tableSectors.push(s);
    }
    next = u32(at + (perSector - 1) * 4);
  }
  const nextSector = (n: number): number => {
    const table = tableSectors[Math.floor(n / perSector)];
    return table === undefined ? END_OF_CHAIN : u32(sectorAt(table) + (n % perSector) * 4);
  };

  /** Follow a chain of blocks and join them, up to `size` bytes. */
  const chain = (start: number, size: number): Uint8Array => {
    const out = new Uint8Array(Math.min(size, MAX_STREAM_BYTES));
    let written = 0;
    for (let s = start, steps = 0; s < END_OF_CHAIN - 2 && written < out.length && steps < MAX_CHAIN; s = nextSector(s), steps++) {
      const piece = bytes.subarray(sectorAt(s), sectorAt(s) + Math.min(sectorSize, out.length - written));
      out.set(piece, written);
      written += sectorSize;
    }
    return out;
  };

  // The directory: 128-byte entries, each a name, a kind, a starting block and a size.
  const directory = chain(u32(48), 4 * 1024 * 1024);
  const dir = new DataView(directory.buffer);
  let root: { start: number; size: number } | null = null;
  let found: { start: number; size: number } | null = null;
  for (let at = 0; at + 128 <= directory.length; at += 128) {
    const type = directory[at + 66];
    if (type === 0) continue;
    const nameBytes = Math.min(64, Math.max(2, dir.getUint16(at + 64, true))) - 2;
    let name = '';
    for (let i = 0; i < nameBytes; i += 2) name += String.fromCharCode(dir.getUint16(at + i, true));
    const entry = { start: dir.getUint32(at + 116, true), size: dir.getUint32(at + 120, true) };
    if (type === 5 && !root) root = entry;
    else if (type === 2 && !found && names.includes(name.toLowerCase())) found = entry;
  }
  if (!found) return null;
  if (found.size >= u32(56)) return chain(found.start, found.size);

  // Small parts live in 64-byte pieces inside a container held by the root entry.
  if (!root) return null;
  const container = chain(root.start, root.size);
  const miniTable = chain(u32(60), u32(64) * sectorSize);
  const mini = new DataView(miniTable.buffer);
  const out = new Uint8Array(found.size);
  let written = 0;
  for (let s = found.start, steps = 0; s < END_OF_CHAIN - 2 && written < out.length && steps < MAX_CHAIN; steps++) {
    out.set(container.subarray(s * miniSize, s * miniSize + Math.min(miniSize, out.length - written)), written);
    written += miniSize;
    s = (s + 1) * 4 <= miniTable.length ? mini.getUint32(s * 4, true) : END_OF_CHAIN;
  }
  return out;
}
