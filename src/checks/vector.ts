import { indexOfBytes } from './office';
import { inflateCapped } from './pdf-images';
import type { Pixels } from './qr';

/**
 * QR codes are sometimes drawn out of shapes (squares, or one long outline)
 * instead of being stored as a picture, which hides them from scanners that
 * only look at pictures. This module reads the drawing instructions as data
 * and paints the dark shapes onto a blank grid of pixels, so the usual QR
 * reader can look at the result. Nothing is displayed, and only straight-edged
 * filled shapes are painted: no text, no fonts, no effects.
 */

/** One filled shape: closed outlines as flat [x0, y0, x1, y1, ...] lists. */
export interface Shape {
  rings: number[][];
  dark: boolean;
  evenOdd: boolean;
}

/** A 2D transform [a, b, c, d, e, f]: x' = a·x + c·y + e, y' = b·x + d·y + f. */
type Matrix = [number, number, number, number, number, number];
const IDENTITY: Matrix = [1, 0, 0, 1, 0, 0];
const multiply = (m: Matrix, n: Matrix): Matrix => [
  m[0] * n[0] + m[2] * n[1],
  m[1] * n[0] + m[3] * n[1],
  m[0] * n[2] + m[2] * n[3],
  m[1] * n[2] + m[3] * n[3],
  m[0] * n[4] + m[2] * n[5] + m[4],
  m[1] * n[4] + m[3] * n[5] + m[5],
];
const apply = (m: Matrix, x: number, y: number): [number, number] => [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
const rectRing = (m: Matrix, x: number, y: number, w: number, h: number): number[] => [
  ...apply(m, x, y),
  ...apply(m, x + w, y),
  ...apply(m, x + w, y + h),
  ...apply(m, x, y + h),
];

const MAX_SIDE = 2000;
const MAX_SHAPES = 60000;
/** Fewer corners than this cannot make a QR code; the smallest has over a hundred. */
const MIN_DARK_CORNERS = 100;
const MAX_FILL_WORK = 250_000_000;
const PIXELS_PER_SQUARE = 6;

interface Box {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
}
function boxOf(ring: number[]): Box {
  const box = { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity };
  for (let i = 0; i + 1 < ring.length; i += 2) {
    box.minX = Math.min(box.minX, ring[i]);
    box.maxX = Math.max(box.maxX, ring[i]);
    box.minY = Math.min(box.minY, ring[i + 1]);
    box.maxY = Math.max(box.maxY, ring[i + 1]);
  }
  return box;
}

/** Paint shapes, in order, onto white. Returns null when there is too little drawn to be a QR code. */
export function rasterise(shapes: Shape[]): Pixels | null {
  const darkBoxes: Box[] = [];
  let corners = 0;
  for (const shape of shapes) {
    if (!shape.dark) continue;
    for (const ring of shape.rings) {
      if (ring.length < 6 || ring.some((v) => !Number.isFinite(v))) continue;
      corners += ring.length / 2;
      darkBoxes.push(boxOf(ring));
    }
  }
  if (corners < MIN_DARK_CORNERS) return null;

  // The size of one square of the code: near the small end of the dark shapes' sizes.
  const sides = darkBoxes.map((b) => Math.min(b.maxX - b.minX, b.maxY - b.minY)).filter((s) => s > 0).sort((a, b) => a - b);
  if (!sides.length) return null;
  const unit = sides[Math.floor(sides.length / 10)];
  // Frame the picture on the small shapes, so a page-wide box or rule does not shrink the code to nothing.
  const small = darkBoxes.filter((b) => Math.max(b.maxX - b.minX, b.maxY - b.minY) <= unit * 8);
  const framed = small.length >= 20 ? small : darkBoxes;
  const frame = framed.reduce(
    (all, b) => ({ minX: Math.min(all.minX, b.minX), minY: Math.min(all.minY, b.minY), maxX: Math.max(all.maxX, b.maxX), maxY: Math.max(all.maxY, b.maxY) }),
    { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity },
  );
  const margin = unit * 4;
  const extent = Math.max(frame.maxX - frame.minX, frame.maxY - frame.minY) + margin * 2;
  if (!(extent > 0)) return null;
  const scale = Math.min(PIXELS_PER_SQUARE / unit, MAX_SIDE / extent);
  const width = Math.max(1, Math.ceil((frame.maxX - frame.minX + margin * 2) * scale));
  const height = Math.max(1, Math.ceil((frame.maxY - frame.minY + margin * 2) * scale));
  const originX = frame.minX - margin;
  const originY = frame.minY - margin;

  const data = new Uint8ClampedArray(width * height * 4).fill(255);
  let work = 0;
  for (const shape of shapes) {
    // Edges of every outline, in pixel units: [x0, y0, x1, y1].
    const edges: number[] = [];
    let top = Infinity;
    let bottom = -Infinity;
    for (const ring of shape.rings) {
      if (ring.length < 6) continue;
      for (let i = 0; i < ring.length; i += 2) {
        const j = (i + 2) % ring.length;
        const y0 = (ring[i + 1] - originY) * scale;
        const y1 = (ring[j + 1] - originY) * scale;
        if (y0 === y1 || !Number.isFinite(y0 + y1)) continue;
        edges.push((ring[i] - originX) * scale, y0, (ring[j] - originX) * scale, y1);
        top = Math.min(top, y0, y1);
        bottom = Math.max(bottom, y0, y1);
      }
    }
    if (!edges.length) continue;
    const firstRow = Math.max(0, Math.ceil(top - 0.5));
    const lastRow = Math.min(height - 1, Math.floor(bottom - 0.5));
    work += Math.max(0, lastRow - firstRow + 1) * (edges.length / 4);
    if (work > MAX_FILL_WORK) return null;
    const value = shape.dark ? 0 : 255;
    for (let row = firstRow; row <= lastRow; row++) {
      const y = row + 0.5;
      const crossings: [number, number][] = [];
      for (let e = 0; e < edges.length; e += 4) {
        const y0 = edges[e + 1];
        const y1 = edges[e + 3];
        if ((y0 <= y && y1 > y) || (y1 <= y && y0 > y)) {
          crossings.push([edges[e] + ((y - y0) / (y1 - y0)) * (edges[e + 2] - edges[e]), y1 > y0 ? 1 : -1]);
        }
      }
      crossings.sort((a, b) => a[0] - b[0]);
      let winding = 0;
      for (let c = 0; c + 1 < crossings.length; c++) {
        winding += shape.evenOdd ? 1 : crossings[c][1];
        const inside = shape.evenOdd ? winding % 2 === 1 : winding !== 0;
        if (!inside) continue;
        const from = Math.max(0, Math.ceil(crossings[c][0] - 0.5));
        const to = Math.min(width - 1, Math.ceil(crossings[c + 1][0] - 0.5) - 1);
        for (let x = from; x <= to; x++) {
          const at = (row * width + x) * 4;
          data[at] = data[at + 1] = data[at + 2] = value;
        }
      }
    }
  }
  return { data, width, height };
}

// ---------------------------------------------------------------- SVG

const NUMBER = /[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?/g;
const numbers = (text: string | null | undefined): number[] => (text?.match(NUMBER) ?? []).map(Number);
const NAMED_LIGHT = new Set(['white', 'ivory', 'snow', 'whitesmoke', 'ghostwhite', 'floralwhite', 'beige', 'lightyellow', 'lightgray', 'lightgrey', 'gainsboro', 'yellow', 'transparent']);

/** Is this fill dark, light, or not painted at all? */
function fillKind(fill: string): 'dark' | 'light' | 'none' {
  const value = fill.trim().toLowerCase();
  if (value === 'none' || value.startsWith('url(')) return 'none';
  let rgb: number[] | null = null;
  const hex = /^#([0-9a-f]{3,8})$/.exec(value)?.[1];
  if (hex && hex.length <= 4) rgb = [0, 1, 2].map((i) => parseInt(hex[i] + hex[i], 16));
  else if (hex) rgb = [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16));
  else if (/^rgba?\(/.test(value)) {
    const parts = numbers(value);
    const percent = value.includes('%') ? 2.55 : 1;
    rgb = parts.slice(0, 3).map((p) => p * percent);
    if (parts.length >= 4 && parts[3] === 0) return 'none';
  }
  if (!rgb) return NAMED_LIGHT.has(value) ? 'light' : 'dark';
  return 0.3 * rgb[0] + 0.59 * rgb[1] + 0.11 * rgb[2] < 128 ? 'dark' : 'light';
}

function parseTransform(text: string | null): Matrix {
  let matrix = IDENTITY;
  for (const match of (text ?? '').matchAll(/(matrix|translate|scale|rotate)\s*\(([^)]*)\)/g)) {
    const n = numbers(match[2]);
    let step: Matrix = IDENTITY;
    if (match[1] === 'matrix' && n.length >= 6) step = [n[0], n[1], n[2], n[3], n[4], n[5]];
    else if (match[1] === 'translate' && n.length) step = [1, 0, 0, 1, n[0], n[1] ?? 0];
    else if (match[1] === 'scale' && n.length) step = [n[0], 0, 0, n[1] ?? n[0], 0, 0];
    else if (match[1] === 'rotate' && n.length) {
      const angle = (n[0] * Math.PI) / 180;
      const turn: Matrix = [Math.cos(angle), Math.sin(angle), -Math.sin(angle), Math.cos(angle), 0, 0];
      const cx = n[1] ?? 0;
      const cy = n[2] ?? 0;
      step = multiply(multiply([1, 0, 0, 1, cx, cy], turn), [1, 0, 0, 1, -cx, -cy]);
    }
    matrix = multiply(matrix, step);
  }
  return matrix;
}

/** How many numbers each path command takes. Curves are flattened to a straight line to their end point. */
const PATH_ARITY: Record<string, number> = { m: 2, l: 2, h: 1, v: 1, c: 6, s: 4, q: 4, t: 2, a: 7, z: 0 };

function pathRings(d: string, matrix: Matrix): number[][] {
  const rings: number[][] = [];
  let ring: number[] = [];
  let x = 0;
  let y = 0;
  let startX = 0;
  let startY = 0;
  const close = () => {
    if (ring.length >= 6) rings.push(ring);
    ring = [];
  };
  for (const match of d.matchAll(/([mlhvcsqtaz])([^mlhvcsqtaz]*)/gi)) {
    const command = match[1];
    const lower = command.toLowerCase();
    const relative = command === lower;
    const arity = PATH_ARITY[lower];
    if (lower === 'z') {
      close();
      x = startX;
      y = startY;
      continue;
    }
    const n = numbers(match[2]);
    for (let i = 0; i + arity <= n.length; i += arity) {
      if (lower === 'h') x = relative ? x + n[i] : n[i];
      else if (lower === 'v') y = relative ? y + n[i] : n[i];
      else {
        const endX = n[i + arity - 2];
        const endY = n[i + arity - 1];
        x = relative ? x + endX : endX;
        y = relative ? y + endY : endY;
      }
      if (lower === 'm' && i === 0) {
        close();
        startX = x;
        startY = y;
      }
      if (ring.length === 0 && lower !== 'm') ring.push(...apply(matrix, startX, startY));
      ring.push(...apply(matrix, x, y));
    }
  }
  close();
  return rings;
}

const SKIPPED_ELEMENTS = new Set(['defs', 'clippath', 'mask', 'symbol', 'pattern', 'marker', 'lineargradient', 'radialgradient', 'filter', 'style', 'script', 'title', 'desc', 'metadata', 'foreignobject', 'text']);

/**
 * The shapes drawn by each SVG picture in a file, painted onto pixels. The
 * file is parsed as data by the browser's HTML parser, which runs nothing
 * and loads nothing; the result is never added to the page.
 */
export function svgPixels(markup: string, max = 4): Pixels[] {
  const out: Pixels[] = [];
  if (!/<svg[\s>]/i.test(markup)) return out;
  const doc = new DOMParser().parseFromString(markup, 'text/html');
  const byId = new Map<string, Element>();
  doc.querySelectorAll('[id]').forEach((el) => byId.set(el.getAttribute('id') ?? '', el));

  const roots = [...doc.querySelectorAll('svg')].filter((svg) => !svg.parentElement?.closest('svg'));
  for (const root of roots.slice(0, max)) {
    const shapes: Shape[] = [];
    const add = (rings: number[][], fill: string, evenOdd: boolean) => {
      const kind = fillKind(fill);
      if (kind !== 'none' && rings.length && shapes.length < MAX_SHAPES) shapes.push({ rings, dark: kind === 'dark', evenOdd });
    };
    const walk = (el: Element, parentMatrix: Matrix, parentFill: string, parentRule: string, depth: number, viaUse: boolean): void => {
      if (depth > 24 || shapes.length >= MAX_SHAPES) return;
      const tag = el.tagName.toLowerCase();
      if (SKIPPED_ELEMENTS.has(tag) && !(viaUse && tag === 'symbol')) return;
      const style = el.getAttribute('style') ?? '';
      const styled = (name: string) => new RegExp(`(?:^|;)\\s*${name}\\s*:\\s*([^;]+)`, 'i').exec(style)?.[1].trim();
      if (/(?:^|;)\s*(display\s*:\s*none|visibility\s*:\s*hidden)/i.test(style) || el.getAttribute('display') === 'none') return;
      const fill = styled('fill') ?? el.getAttribute('fill') ?? parentFill;
      const rule = styled('fill-rule') ?? el.getAttribute('fill-rule') ?? parentRule;
      const matrix = multiply(parentMatrix, parseTransform(el.getAttribute('transform')));
      const number = (name: string) => numbers(el.getAttribute(name))[0] ?? 0;
      const evenOdd = rule === 'evenodd';

      if (tag === 'rect') {
        if (number('width') > 0 && number('height') > 0) add([rectRing(matrix, number('x'), number('y'), number('width'), number('height'))], fill, evenOdd);
      } else if (tag === 'circle' || tag === 'ellipse') {
        // Dots are painted as squares; a QR reader copes with that.
        const rx = tag === 'circle' ? number('r') : number('rx');
        const ry = tag === 'circle' ? number('r') : number('ry');
        if (rx > 0 && ry > 0) add([rectRing(matrix, number('cx') - rx, number('cy') - ry, rx * 2, ry * 2)], fill, evenOdd);
      } else if (tag === 'polygon') {
        const points = numbers(el.getAttribute('points'));
        const ring: number[] = [];
        for (let i = 0; i + 1 < points.length; i += 2) ring.push(...apply(matrix, points[i], points[i + 1]));
        add([ring], fill, evenOdd);
      } else if (tag === 'path') {
        add(pathRings(el.getAttribute('d') ?? '', matrix), fill, evenOdd);
      } else if (tag === 'use') {
        const target = byId.get((el.getAttribute('href') ?? el.getAttribute('xlink:href') ?? '').replace(/^#/, ''));
        if (target && !viaUseLoop.has(target)) {
          viaUseLoop.add(target);
          walk(target, multiply(matrix, [1, 0, 0, 1, number('x'), number('y')]), fill, rule, depth + 1, true);
          viaUseLoop.delete(target);
        }
      } else {
        for (const child of el.children) walk(child, matrix, fill, rule, depth + 1, false);
      }
    };
    const viaUseLoop = new Set<Element>();
    walk(root, IDENTITY, 'black', 'nonzero', 0, false);
    const pixels = rasterise(shapes);
    if (pixels) out.push(pixels);
  }
  return out;
}

const DATA_PICTURE = /data:image\/(?:png|jpe?g|gif|bmp|webp|tiff?)\s*;\s*base64\s*,\s*([A-Za-z0-9+/=\s]{40,})/gi;

/** Pictures stored inside a web page or SVG file as text. */
export function embeddedPictures(markup: string, max: number): Uint8Array[] {
  const images: Uint8Array[] = [];
  for (const match of markup.matchAll(DATA_PICTURE)) {
    if (images.length >= max) break;
    try {
      const binary = atob(match[1].replace(/\s+/g, ''));
      images.push(Uint8Array.from(binary, (c) => c.charCodeAt(0)));
    } catch {
      // Not valid base64: nothing to scan.
    }
  }
  return images;
}

// ---------------------------------------------------------------- PDF

const MAX_DRAWING_BYTES = 8 * 1024 * 1024;
const MAX_DRAWINGS = 40;
const latin1 = new TextDecoder('latin1');
const FILL_OPERATORS = new Set(['f', 'F', 'f*', 'B', 'B*', 'b', 'b*']);
const DROP_OPERATORS = new Set(['S', 's', 'n']);

/** Undo ASCII85, a way of writing binary data as printable text. Returns null if the text is not valid. */
function ascii85(data: Uint8Array): Uint8Array | null {
  const out: number[] = [];
  let group: number[] = [];
  const flush = (count: number) => {
    let value = 0;
    for (let i = 0; i < 5; i++) value = value * 85 + (group[i] ?? 84);
    for (let i = 0; i < count; i++) out.push(Math.floor(value / 256 ** (3 - i)) & 0xff);
    group = [];
  };
  for (const byte of data) {
    if (byte === 0x7e) break; // "~>" ends the data
    if (byte <= 0x20) continue;
    if (byte === 0x7a && group.length === 0) {
      out.push(0, 0, 0, 0);
      continue;
    }
    if (byte < 0x21 || byte > 0x75) return null;
    group.push(byte - 0x21);
    if (group.length === 5) flush(4);
  }
  if (group.length === 1) return null;
  if (group.length > 1) flush(group.length - 1);
  return Uint8Array.from(out);
}

/** Read one page drawing (a PDF content stream) into filled shapes. */
function drawingShapes(text: string): Shape[] {
  const shapes: Shape[] = [];
  // Text shown on the page and pictures written inline can contain anything; take them out first.
  const cleaned = text.replace(/\((?:\\[\s\S]|[^\\()])*\)/g, ' ').replace(/\bBI\b[\s\S]*?\bEI\b/g, ' ');
  let matrix: Matrix = IDENTITY;
  let dark = true;
  const saved: { matrix: Matrix; dark: boolean }[] = [];
  let rings: number[][] = [];
  let ring: number[] = [];
  let operands: number[] = [];
  let named = false;
  const endRing = () => {
    if (ring.length >= 6) rings.push(ring);
    ring = [];
  };
  // PDF pages count upwards from the bottom; pictures count downwards. Flip so the code is not mirrored.
  const point = (x: number, y: number): [number, number] => {
    const [px, py] = apply(matrix, x, y);
    return [px, -py];
  };

  for (const token of cleaned.split(/[\s[\]<>]+/)) {
    if (!token) continue;
    if (/^[-+]?(?:\d+\.?\d*|\.\d+)$/.test(token)) {
      operands.push(Number(token));
      continue;
    }
    if (token.startsWith('/')) {
      named = true;
      continue;
    }
    const n = operands;
    if (token === 'q') saved.push({ matrix, dark });
    else if (token === 'Q') {
      const state = saved.pop();
      if (state) ({ matrix, dark } = state);
    } else if (token === 'cm' && n.length >= 6) matrix = multiply(matrix, n.slice(-6) as Matrix);
    else if (token === 'g' && n.length >= 1) dark = n[n.length - 1] < 0.5;
    else if (token === 'rg' && n.length >= 3) dark = 0.3 * n[n.length - 3] + 0.59 * n[n.length - 2] + 0.11 * n[n.length - 1] < 0.5;
    else if (token === 'k' && n.length >= 4) {
      const [c, m, y, k] = n.slice(-4);
      dark = (1 - k) * (1 - (0.3 * c + 0.59 * m + 0.11 * y)) < 0.5;
    } else if (token === 'sc' || token === 'scn') {
      if (named || n.length === 0) dark = false;
      else if (n.length === 1) dark = n[0] < 0.5;
      else if (n.length === 3) dark = 0.3 * n[0] + 0.59 * n[1] + 0.11 * n[2] < 0.5;
      else if (n.length === 4) dark = (1 - n[3]) * (1 - (0.3 * n[0] + 0.59 * n[1] + 0.11 * n[2])) < 0.5;
    } else if (token === 're' && n.length >= 4) {
      endRing();
      const [x, y, w, h] = n.slice(-4);
      rings.push([...point(x, y), ...point(x + w, y), ...point(x + w, y + h), ...point(x, y + h)]);
    } else if (token === 'm' && n.length >= 2) {
      endRing();
      ring.push(...point(n[n.length - 2], n[n.length - 1]));
    } else if ((token === 'l' || token === 'c' || token === 'v' || token === 'y') && n.length >= 2) {
      ring.push(...point(n[n.length - 2], n[n.length - 1]));
    } else if (token === 'h') endRing();
    else if (FILL_OPERATORS.has(token)) {
      endRing();
      if (rings.length && shapes.length < MAX_SHAPES) shapes.push({ rings, dark, evenOdd: token.endsWith('*') });
      rings = [];
    } else if (DROP_OPERATORS.has(token)) {
      rings = [];
      ring = [];
    }
    operands = [];
    named = false;
  }
  return shapes;
}

/**
 * QR codes drawn onto a PDF's pages as filled shapes. Each page drawing is
 * read as a list of instructions and only its filled shapes are painted;
 * the PDF itself is never displayed.
 */
export function pdfVectorPixels(bytes: Uint8Array, max = 4): Pixels[] {
  const out: Pixels[] = [];
  let position = 0;
  let drawings = 0;
  while (out.length < max && drawings < MAX_DRAWINGS) {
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

    // Pictures, fonts and the file's own bookkeeping are not page drawings.
    if (/\/Subtype\s*\/Image\b|\/Type\s*\/(XRef|ObjStm|Metadata|EmbeddedFile)\b|\/Length1\b|\/FontFile/.test(dict)) continue;
    const filters = [...dict.matchAll(/\/(DCTDecode|FlateDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode|LZWDecode|RunLengthDecode|ASCII85Decode|ASCIIHexDecode)\b/g)].map((m) => m[1]);
    // Unpack the drawing: plain, compressed, or compressed and then written out as text.
    let data: Uint8Array | null = bytes.subarray(dataStart, Math.min(dataEnd, dataStart + MAX_DRAWING_BYTES));
    for (const filter of filters) {
      if (!data) break;
      if (filter === 'FlateDecode') data = inflateCapped(data, MAX_DRAWING_BYTES);
      else if (filter === 'ASCII85Decode') data = ascii85(data);
      else data = null;
    }
    if (!data) continue;
    const text = latin1.decode(data);
    // A code needs dozens of shapes; skip drawings with only a few.
    if ((text.match(/\sre\b/g)?.length ?? 0) < 20 && (text.match(/\sl\b/g)?.length ?? 0) < 60) continue;
    drawings++;
    const pixels = rasterise(drawingShapes(text));
    if (pixels) out.push(pixels);
  }
  return out;
}
