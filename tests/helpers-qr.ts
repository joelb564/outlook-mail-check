import qrcode from 'qrcode-generator';
import type { Pixels } from '../src/checks/qr';

/** The grid of dark squares for a QR code holding `text`. */
export function qrMatrix(text: string): boolean[][] {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  return Array.from({ length: n }, (_, r) => Array.from({ length: n }, (_, c) => qr.isDark(r, c)));
}

/** Draw a QR code as raw pixels, the way a decoded image would arrive. */
export function qrPixels(text: string, scale = 6, margin = 4): Pixels {
  const m = qrMatrix(text);
  const n = m.length;
  const size = (n + margin * 2) * scale;
  const data = new Uint8ClampedArray(size * size * 4).fill(255);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const r = Math.floor(y / scale) - margin;
      const c = Math.floor(x / scale) - margin;
      if (r >= 0 && c >= 0 && r < n && c < n && m[r][c]) {
        const i = (y * size + x) * 4;
        data[i] = data[i + 1] = data[i + 2] = 0;
      }
    }
  }
  return { data, width: size, height: size };
}

export function blankPixels(width: number, height: number): Pixels {
  return { data: new Uint8ClampedArray(width * height * 4).fill(255), width, height };
}

/** Copy `src` onto `dst` with its top-left corner at (x, y). */
export function paste(dst: Pixels, src: Pixels, x: number, y: number): Pixels {
  for (let row = 0; row < src.height; row++) {
    const from = row * src.width * 4;
    dst.data.set(src.data.subarray(from, from + src.width * 4), ((y + row) * dst.width + x) * 4);
  }
  return dst;
}

export function crop(src: Pixels, x: number, y: number, width: number, height: number): Pixels {
  const out = blankPixels(width, height);
  for (let row = 0; row < height; row++) {
    const from = ((y + row) * src.width + x) * 4;
    out.data.set(src.data.subarray(from, from + width * 4), row * width * 4);
  }
  return out;
}
