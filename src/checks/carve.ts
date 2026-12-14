import { indexOfBytes } from './office';

const PNG_SIGNATURE = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_PICTURE_BYTES = 20 * 1024 * 1024;
const latin1 = new TextDecoder('latin1');

const be32 = (bytes: Uint8Array, at: number) => ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;

/** End of the PNG starting at `start`, found by walking its blocks, or -1 if it is cut short. */
function pngEnd(bytes: Uint8Array, start: number): number {
  let at = start + 8;
  while (at + 12 <= bytes.length && at - start <= MAX_PICTURE_BYTES) {
    const length = be32(bytes, at);
    const next = at + 12 + length;
    if (next > bytes.length) return -1;
    if (bytes[at + 4] === 0x49 && bytes[at + 5] === 0x45 && bytes[at + 6] === 0x4e && bytes[at + 7] === 0x44) return next;
    at = next;
  }
  return -1;
}

/** End of the JPEG starting at `start`, found by walking its sections, or -1 if it is not a whole picture. */
function jpegEnd(bytes: Uint8Array, start: number): number {
  let at = start + 2;
  while (at + 4 <= bytes.length) {
    if (bytes[at] !== 0xff) return -1;
    const marker = bytes[at + 1];
    if (marker === 0xff) {
      at++;
      continue;
    }
    if (marker === 0xd8 || marker === 0xd9 || marker === 0x00) return -1;
    const length = (bytes[at + 2] << 8) | bytes[at + 3];
    if (length < 2) return -1;
    at += 2 + length;
    if (marker !== 0xda) continue;
    // Picture data: runs to the end marker. Inside it, 0xFF is always followed by 0x00 or a restart marker.
    for (; at + 1 < bytes.length && at - start <= MAX_PICTURE_BYTES; at++) {
      if (bytes[at] === 0xff && bytes[at + 1] === 0xd9) return at + 2;
    }
    return -1;
  }
  return -1;
}

/**
 * PNG and JPEG pictures stored whole inside another file, found by their
 * opening bytes. Older Office files keep their pictures this way. A picture
 * the file has stored in scattered pieces will not be found.
 */
export function carveImages(bytes: Uint8Array, max: number): Uint8Array[] {
  const images: Uint8Array[] = [];
  let at = 0;
  while (images.length < max && at < bytes.length - 16) {
    const png = indexOfBytes(bytes, PNG_SIGNATURE, false, at);
    let jpeg = at;
    for (; jpeg < bytes.length - 3; jpeg++) {
      if (bytes[jpeg] === 0xff && bytes[jpeg + 1] === 0xd8 && bytes[jpeg + 2] === 0xff) break;
    }
    if (jpeg >= bytes.length - 3) jpeg = -1;
    if (png === -1 && jpeg === -1) break;
    const start = png !== -1 && (jpeg === -1 || png < jpeg) ? png : jpeg;
    const end = start === png ? pngEnd(bytes, start) : jpegEnd(bytes, start);
    if (end === -1) {
      at = start + 3;
    } else {
      images.push(bytes.subarray(start, end));
      at = end;
    }
  }
  return images;
}

/** Pictures stored in a rich-text file, where they are written out as hexadecimal text. */
export function rtfImages(bytes: Uint8Array, max: number): Uint8Array[] {
  const images: Uint8Array[] = [];
  const text = latin1.decode(bytes);
  const picture = /\\(?:pngblip|jpegblip)\b/g;
  for (let match = picture.exec(text); match && images.length < max; match = picture.exec(text)) {
    let at = picture.lastIndex;
    // Skip the picture's settings (control words and nested groups) to reach its data.
    for (;;) {
      const rest = /^(?:\s+|\\\*?[a-z]+-?\d* ?|\{[^{}]*\})/i.exec(text.slice(at, at + 400));
      if (!rest) break;
      at += rest[0].length;
    }
    const end = text.indexOf('}', at);
    const hex = text.slice(at, end === -1 ? text.length : end).replace(/\s+/g, '');
    if (hex.length < 32 || hex.length > MAX_PICTURE_BYTES * 2 || /[^0-9a-f]/i.test(hex)) continue;
    const out = new Uint8Array(hex.length >> 1);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    images.push(out);
  }
  return images;
}
