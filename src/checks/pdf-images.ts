import { Unzlib } from 'fflate';
import { indexOfBytes } from './office';
import type { Pixels } from './qr';

const MAX_IMAGES = 20;
const MAX_SIDE = 5000;
const MAX_RAW_BYTES = 40 * 1024 * 1024;
const latin1 = new TextDecoder('latin1');

export function inflateCapped(data: Uint8Array, cap: number): Uint8Array | null {
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    const stream = new Unzlib((chunk) => {
      total += chunk.length;
      if (total > cap) throw new Error('too large');
      chunks.push(chunk);
    });
    for (let at = 0; at < data.length; at += 4096) stream.push(data.subarray(at, at + 4096), at + 4096 >= data.length);
  } catch {
    return null;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/** Undo PNG-style row filtering, which PDFs often apply before compressing pixel data. */
function unfilterRows(data: Uint8Array, rowBytes: number, height: number, bytesPerPixel: number): Uint8Array | null {
  if (data.length < (rowBytes + 1) * height) return null;
  const out = new Uint8Array(rowBytes * height);
  for (let y = 0; y < height; y++) {
    const filter = data[y * (rowBytes + 1)];
    const src = y * (rowBytes + 1) + 1;
    const dst = y * rowBytes;
    for (let x = 0; x < rowBytes; x++) {
      const left = x >= bytesPerPixel ? out[dst + x - bytesPerPixel] : 0;
      const up = y > 0 ? out[dst - rowBytes + x] : 0;
      const upLeft = y > 0 && x >= bytesPerPixel ? out[dst - rowBytes + x - bytesPerPixel] : 0;
      let predicted = 0;
      if (filter === 1) predicted = left;
      else if (filter === 2) predicted = up;
      else if (filter === 3) predicted = (left + up) >> 1;
      else if (filter === 4) {
        const p = left + up - upLeft;
        const pa = Math.abs(p - left);
        const pb = Math.abs(p - up);
        const pc = Math.abs(p - upLeft);
        predicted = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft;
      }
      out[dst + x] = (data[src + x] + predicted) & 0xff;
    }
  }
  return out;
}

/** Turn a PDF image's raw samples into greyscale pixels. Returns null for layouts this does not handle. */
function toPixels(raw: Uint8Array, width: number, height: number, bits: number, predictor: boolean): Pixels | null {
  const perRow = raw.length / height - (predictor ? 1 : 0);
  if (!Number.isInteger(perRow) || perRow <= 0) return null;
  let channels: number;
  if (bits === 1) {
    if (perRow !== Math.ceil(width / 8)) return null;
    channels = 1;
  } else if (bits === 8) {
    channels = perRow / width;
    if (![1, 3, 4].includes(channels)) return null;
  } else {
    return null;
  }
  const samples = predictor ? unfilterRows(raw, perRow, height, bits === 8 ? channels : 1) : raw;
  if (!samples) return null;

  const data = new Uint8ClampedArray(width * height * 4);
  // Palette images store small index numbers, not shades; stretch them to the full range.
  let peak = 0;
  if (bits === 8 && channels === 1) for (let i = 0; i < samples.length; i += 97) peak = Math.max(peak, samples[i]);
  const stretch = bits === 8 && channels === 1 && peak > 0 && peak < 16 ? 255 / peak : 1;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      let level: number;
      if (bits === 1) {
        level = (samples[y * perRow + (x >> 3)] >> (7 - (x & 7))) & 1 ? 255 : 0;
      } else {
        const at = y * perRow + x * channels;
        if (channels === 1) level = Math.min(255, samples[at] * stretch);
        else if (channels === 3) level = 0.299 * samples[at] + 0.587 * samples[at + 1] + 0.114 * samples[at + 2];
        else level = 255 - Math.max(samples[at], samples[at + 1], samples[at + 2], samples[at + 3]);
      }
      const i = (y * width + x) * 4;
      data[i] = data[i + 1] = data[i + 2] = level;
      data[i + 3] = 255;
    }
  }
  return { data, width, height };
}

/**
 * The pictures stored in a PDF: JPEGs as their own bytes (for the browser
 * to decode) and plainly stored pixel data as ready pixels. The PDF is
 * never rendered; pictures drawn as shapes rather than stored as images
 * are not found.
 */
export function extractPdfImages(bytes: Uint8Array): { jpegs: Uint8Array[]; rasters: Pixels[] } {
  const jpegs: Uint8Array[] = [];
  const rasters: Pixels[] = [];
  let position = 0;
  while (jpegs.length + rasters.length < MAX_IMAGES) {
    const keyword = indexOfBytes(bytes, 'stream', false, position);
    if (keyword === -1) break;
    let dataStart = keyword + 6;
    if (bytes[dataStart] === 0x0d) dataStart++;
    const isEnd = keyword >= 3 && latin1.decode(bytes.subarray(keyword - 3, keyword)) === 'end';
    if (isEnd || bytes[dataStart] !== 0x0a) {
      position = keyword + 6;
      continue;
    }
    dataStart++;
    const end = indexOfBytes(bytes, 'endstream', false, dataStart);
    const dataEnd = end === -1 ? bytes.length : end;
    const before = latin1.decode(bytes.subarray(Math.max(position, keyword - 2048), keyword));
    const dict = before.slice(Math.max(0, before.lastIndexOf('obj')));
    position = end === -1 ? bytes.length : end + 9;

    if (!/\/Subtype\s*\/Image\b/.test(dict)) continue;
    const width = Number(/\/Width\s+(\d+)\b(?!\s+\d+\s+R)/.exec(dict)?.[1]);
    const height = Number(/\/Height\s+(\d+)\b(?!\s+\d+\s+R)/.exec(dict)?.[1]);
    if (!(width >= 21 && height >= 21 && width <= MAX_SIDE && height <= MAX_SIDE)) continue;
    let data = bytes.subarray(dataStart, dataEnd);
    while (data.length && (data[data.length - 1] === 0x0a || data[data.length - 1] === 0x0d)) data = data.subarray(0, data.length - 1);

    const filters = [...dict.matchAll(/\/(DCTDecode|FlateDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode|LZWDecode|RunLengthDecode|ASCII85Decode|ASCIIHexDecode)\b/g)].map((m) => m[1]);
    if (filters.length === 1 && filters[0] === 'DCTDecode') {
      jpegs.push(data);
    } else if (filters.length === 1 && filters[0] === 'FlateDecode') {
      const bits = Number(/\/BitsPerComponent\s+(\d+)/.exec(dict)?.[1] ?? (/\/ImageMask\s+true/.test(dict) ? 1 : 8));
      const predictor = Number(/\/Predictor\s+(\d+)/.exec(dict)?.[1] ?? 1) >= 10;
      const raw = inflateCapped(data, Math.min(MAX_RAW_BYTES, (width * 4 + 1) * height + 64));
      const pixels = raw ? toPixels(raw, width, height, bits, predictor) : null;
      if (pixels) rasters.push(pixels);
    }
  }
  return { jpegs, rasters };
}
