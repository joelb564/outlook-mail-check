import { unzlibSync } from 'fflate';
import type { Pixels } from './qr';

const MAX_PIXELS = 16 * 1024 * 1024;
const MAX_STRIPS = 20000;

export function isTiff(bytes: Uint8Array): boolean {
  return (
    bytes.length > 8 &&
    ((bytes[0] === 0x49 && bytes[1] === 0x49 && bytes[2] === 0x2a && bytes[3] === 0) ||
      (bytes[0] === 0x4d && bytes[1] === 0x4d && bytes[2] === 0 && bytes[3] === 0x2a))
  );
}

/** TIFF's variety of LZW: codes written most-significant bit first, growing one code early. */
function lzw(data: Uint8Array, expected: number): Uint8Array {
  const out = new Uint8Array(expected);
  let length = 0;
  // Each table entry is the previous entry plus one byte.
  const prefix = new Int32Array(4096);
  const suffix = new Uint8Array(4096);
  const sizeOf = new Int32Array(4096);
  for (let i = 0; i < 256; i++) {
    prefix[i] = -1;
    suffix[i] = i;
    sizeOf[i] = 1;
  }
  let next = 258;
  let width = 9;
  let previous = -1;
  let buffer = 0;
  let bits = 0;
  let at = 0;
  const write = (code: number): number => {
    const size = sizeOf[code];
    let position = length + size - 1;
    let first = code;
    for (let c = code; c !== -1; c = prefix[c]) {
      if (position < expected) out[position] = suffix[c];
      position--;
      first = c;
    }
    length += size;
    return suffix[first];
  };
  while (length < expected) {
    while (bits < width) {
      if (at >= data.length) return out;
      buffer = ((buffer << 8) | data[at++]) >>> 0;
      bits += 8;
    }
    const code = (buffer >>> (bits - width)) & ((1 << width) - 1);
    bits -= width;
    buffer &= (1 << bits) - 1;
    if (code === 257) break;
    if (code === 256) {
      next = 258;
      width = 9;
      previous = -1;
      continue;
    }
    if (previous === -1) {
      if (code >= 256) break;
      write(code);
    } else if (code < next) {
      const first = write(code);
      if (next < 4096) {
        prefix[next] = previous;
        suffix[next] = first;
        sizeOf[next] = sizeOf[previous] + 1;
        next++;
      }
    } else if (code === next && next < 4096) {
      // The entry being defined right now: the previous text plus its own first byte.
      let first = previous;
      while (prefix[first] !== -1) first = prefix[first];
      prefix[next] = previous;
      suffix[next] = suffix[first];
      sizeOf[next] = sizeOf[previous] + 1;
      next++;
      write(code);
    } else {
      break;
    }
    previous = code;
    if (next >= (1 << width) - 1 && width < 12) width++;
  }
  return out;
}

function packBits(data: Uint8Array, expected: number): Uint8Array {
  const out = new Uint8Array(expected);
  let length = 0;
  for (let at = 0; at < data.length && length < expected; ) {
    const n = data[at++];
    if (n < 128) {
      for (let i = 0; i <= n && at < data.length && length < expected; i++) out[length++] = data[at++];
    } else if (n > 128) {
      const value = data[at++] ?? 0;
      for (let i = 0; i < 257 - n && length < expected; i++) out[length++] = value;
    }
  }
  return out;
}

/**
 * Turn a TIFF picture into raw pixels. Browsers cannot decode TIFF, so this
 * reads the common kinds directly: uncompressed, LZW, Deflate and PackBits,
 * in black-and-white, greyscale, palette or colour. Fax-compressed and tiled
 * TIFFs are not read. Returns null for anything it cannot decode.
 */
export function decodeTiff(bytes: Uint8Array): Pixels | null {
  try {
    return decode(bytes);
  } catch {
    return null;
  }
}

function decode(bytes: Uint8Array): Pixels | null {
  if (!isTiff(bytes)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const little = bytes[0] === 0x49;
  const u16 = (at: number) => view.getUint16(at, little);
  const u32 = (at: number) => view.getUint32(at, little);

  const directory = u32(4);
  const count = u16(directory);
  const tags = new Map<number, number[]>();
  for (let i = 0; i < count; i++) {
    const entry = directory + 2 + i * 12;
    const type = u16(entry + 2);
    const n = u32(entry + 4);
    const size = type === 3 ? 2 : type === 4 ? 4 : type === 1 ? 1 : 0;
    if (!size || n > MAX_STRIPS * 3) continue;
    const from = n * size <= 4 ? entry + 8 : u32(entry + 8);
    const values: number[] = [];
    for (let k = 0; k < n; k++) values.push(size === 2 ? u16(from + k * 2) : size === 4 ? u32(from + k * 4) : bytes[from + k]);
    tags.set(u16(entry), values);
  }
  const one = (tag: number, fallback: number) => tags.get(tag)?.[0] ?? fallback;

  const width = one(256, 0);
  const height = one(257, 0);
  const bits = one(258, 1);
  const compression = one(259, 1);
  const photometric = one(262, 1);
  const samples = one(277, 1);
  const rowsPerStrip = Math.min(one(278, height), height);
  const offsets = tags.get(273);
  const counts = tags.get(279);
  const palette = tags.get(320);
  if (!width || !height || width * height > MAX_PIXELS || !offsets || tags.has(322)) return null;
  if (one(284, 1) !== 1 || !(bits === 1 || bits === 8) || (bits === 1 && samples !== 1) || samples > 4) return null;
  if (![1, 5, 8, 32946, 32773].includes(compression) || photometric > 3) return null;
  if (photometric === 2 && samples < 3) return null;
  if (photometric === 3 && (!palette || bits !== 8)) return null;

  const rowBytes = bits === 1 ? Math.ceil(width / 8) : width * samples;
  const data = new Uint8ClampedArray(width * height * 4).fill(255);
  const differencing = one(317, 1) === 2 && bits === 8;
  let row = 0;
  for (let strip = 0; strip < offsets.length && row < height; strip++) {
    const rows = Math.min(rowsPerStrip, height - row);
    const expected = rows * rowBytes;
    const from = offsets[strip];
    const packed = bytes.subarray(from, counts?.[strip] !== undefined ? from + counts[strip] : bytes.length);
    let raw: Uint8Array;
    if (compression === 1) raw = packed;
    else if (compression === 5) raw = lzw(packed, expected);
    else if (compression === 32773) raw = packBits(packed, expected);
    else raw = unzlibSync(packed, { out: new Uint8Array(expected) });
    if (raw.length < expected) return null;

    for (let r = 0; r < rows; r++, row++) {
      const line = raw.subarray(r * rowBytes, (r + 1) * rowBytes);
      if (differencing) {
        // Each value is stored as its difference from the one to its left.
        const copy = Uint8Array.from(line);
        for (let i = samples; i < copy.length; i++) copy[i] = (copy[i] + copy[i - samples]) & 0xff;
        paint(copy);
      } else {
        paint(line);
      }
    }

    function paint(line: Uint8Array): void {
      for (let x = 0; x < width; x++) {
        const out = (row * width + x) * 4;
        let red: number;
        let green: number;
        let blue: number;
        if (bits === 1) {
          const set = (line[x >> 3] >> (7 - (x & 7))) & 1;
          red = green = blue = (photometric === 0 ? !set : set) ? 255 : 0;
        } else if (photometric === 2) {
          red = line[x * samples];
          green = line[x * samples + 1];
          blue = line[x * samples + 2];
        } else if (photometric === 3 && palette) {
          const index = line[x * samples];
          const entries = palette.length / 3;
          red = palette[index] >> 8;
          green = palette[entries + index] >> 8;
          blue = palette[entries * 2 + index] >> 8;
        } else {
          const value = line[x * samples];
          red = green = blue = photometric === 0 ? 255 - value : value;
        }
        data[out] = red;
        data[out + 1] = green;
        data[out + 2] = blue;
      }
    }
  }
  return { data, width, height };
}
