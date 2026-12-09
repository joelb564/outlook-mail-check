import jsQR from 'jsqr';

export interface Pixels {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

const MAX_CODES_PER_PICTURE = 6;
const TILE = 1000;
const TILE_STEP = 600;
const MAX_TILES = 30;

function decodeOne(pixels: Pixels) {
  if (pixels.width < 21 || pixels.height < 21) return null;
  const code = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' });
  return code?.data ? code : null;
}

/** The text stored in a QR code in this picture, or null if there is none. Nothing is contacted. */
export function readQr(pixels: Pixels): string | null {
  return decodeOne(pixels)?.data ?? null;
}

export function cropPixels(src: Pixels, x: number, y: number, width: number, height: number): Pixels {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let row = 0; row < height; row++) {
    const from = ((y + row) * src.width + x) * 4;
    data.set(src.data.subarray(from, from + width * 4), row * width * 4);
  }
  return { data, width, height };
}

function upscale(src: Pixels, factor: number): Pixels {
  const width = src.width * factor;
  const height = src.height * factor;
  const data = new Uint8ClampedArray(width * height * 4);
  const from = new Uint32Array(src.data.buffer, src.data.byteOffset, src.width * src.height);
  const to = new Uint32Array(data.buffer);
  for (let y = 0; y < height; y++) {
    const sourceRow = Math.floor(y / factor) * src.width;
    for (let x = 0; x < width; x++) to[y * width + x] = from[sourceRow + Math.floor(x / factor)];
  }
  return { data, width, height };
}

/**
 * True when a picture is all one shade, so it cannot hold a QR code. Saves
 * decoding empty areas. Counts samples rather than a share of the picture,
 * so a small code in a large empty picture is not mistaken for nothing.
 */
function isBlank(pixels: Pixels): boolean {
  let dark = 0;
  let total = 0;
  for (let i = 0; i < pixels.data.length; i += 4 * 7) {
    if (pixels.data[i] + pixels.data[i + 1] + pixels.data[i + 2] < 384) dark++;
    total++;
  }
  return dark < 12 || total - dark < 12;
}

/** Every QR code in one region. Each one found is painted over (in a copy) so the next can be seen. */
function scanRegion(region: Pixels, found: Set<string>): Pixels {
  let working = region;
  for (let i = 0; i < MAX_CODES_PER_PICTURE; i++) {
    if (isBlank(working)) break;
    const code = decodeOne(working);
    if (!code) break;
    found.add(code.data);
    if (working === region) working = { ...region, data: new Uint8ClampedArray(region.data) };
    const corners = [code.location.topLeftCorner, code.location.topRightCorner, code.location.bottomLeftCorner, code.location.bottomRightCorner];
    const xs = corners.map((c) => c.x);
    const ys = corners.map((c) => c.y);
    const pad = Math.ceil((Math.max(...xs) - Math.min(...xs)) * 0.08) + 2;
    const x0 = Math.max(0, Math.floor(Math.min(...xs)) - pad);
    const x1 = Math.min(working.width, Math.ceil(Math.max(...xs)) + pad);
    const y0 = Math.max(0, Math.floor(Math.min(...ys)) - pad);
    const y1 = Math.min(working.height, Math.ceil(Math.max(...ys)) + pad);
    for (let y = y0; y < y1; y++) working.data.fill(255, (y * working.width + x0) * 4, (y * working.width + x1) * 4);
  }
  return working;
}

/**
 * Every QR code that can be read from a picture: several codes in one
 * picture (the decoder gives up when it sees two at once, so the picture is
 * also searched in overlapping sections), a small code in a large picture,
 * and a code drawn too finely to read until enlarged.
 */
export function readAllQr(pixels: Pixels): string[] {
  const found = new Set<string>();
  const rest = scanRegion(pixels, found);
  const section = (x: number, y: number, width: number, height: number) => {
    if (width >= 21 && height >= 21) scanRegion(cropPixels(rest, x, y, width, height), found);
  };

  if (pixels.width > TILE * 1.2 || pixels.height > TILE * 1.2) {
    const starts = (length: number) => {
      const out: number[] = [];
      for (let at = 0; at + TILE < length; at += TILE_STEP) out.push(at);
      out.push(Math.max(0, length - TILE));
      return out;
    };
    let tiles = 0;
    for (const y of starts(pixels.height)) {
      for (const x of starts(pixels.width)) {
        if (++tiles > MAX_TILES) break;
        section(x, y, Math.min(TILE, pixels.width - x), Math.min(TILE, pixels.height - y));
      }
    }
  } else if (found.size === 0 && !isBlank(pixels)) {
    // Halves and quarters, overlapping a little in the middle.
    const w = Math.ceil(pixels.width * 0.55);
    const h = Math.ceil(pixels.height * 0.55);
    const right = pixels.width - w;
    const bottom = pixels.height - h;
    section(0, 0, w, pixels.height);
    section(right, 0, w, pixels.height);
    section(0, 0, pixels.width, h);
    section(0, bottom, pixels.width, h);
    if (found.size === 0) {
      section(0, 0, w, h);
      section(right, 0, w, h);
      section(0, bottom, w, h);
      section(right, bottom, w, h);
    }
  }
  if (found.size === 0 && Math.max(pixels.width, pixels.height) <= 500 && !isBlank(pixels)) {
    scanRegion(upscale(pixels, 4), found);
  }
  return [...found];
}

/** Two pictures joined side by side (or stacked), padded with white where sizes differ. */
export function stitch(a: Pixels, b: Pixels, direction: 'across' | 'down'): Pixels {
  const width = direction === 'across' ? a.width + b.width : Math.max(a.width, b.width);
  const height = direction === 'across' ? Math.max(a.height, b.height) : a.height + b.height;
  const data = new Uint8ClampedArray(width * height * 4).fill(255);
  const place = (src: Pixels, x: number, y: number) => {
    for (let row = 0; row < src.height; row++) {
      const from = row * src.width * 4;
      data.set(src.data.subarray(from, from + src.width * 4), ((y + row) * width + x) * 4);
    }
  };
  place(a, 0, 0);
  place(b, direction === 'across' ? a.width : 0, direction === 'across' ? 0 : a.height);
  return { data, width, height };
}

/** Draw a grid of dark and light squares as a picture, with a white border, so it can be read as a QR code. */
export function gridToPixels(grid: boolean[][], cellWidth = 6, cellHeight = 6, margin = 4): Pixels {
  const rows = grid.length;
  const cols = Math.max(...grid.map((r) => r.length));
  const width = (cols + margin * 2) * cellWidth;
  const height = (rows + margin * 2) * cellHeight;
  const data = new Uint8ClampedArray(width * height * 4).fill(255);
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < grid[r].length; c++) {
      if (!grid[r][c]) continue;
      for (let y = 0; y < cellHeight; y++) {
        const start = (((r + margin) * cellHeight + y) * width + (c + margin) * cellWidth) * 4;
        for (let i = 0; i < cellWidth * 4; i += 4) {
          data[start + i] = data[start + i + 1] = data[start + i + 2] = 0;
        }
      }
    }
  }
  return { data, width, height };
}
