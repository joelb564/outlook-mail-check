import { gridToPixels, readQr } from './qr';

const MIN_SIDE = 21; // the smallest QR code is 21 squares across
const MAX_SIDE = 200;

const NAMED: Record<string, number> = { black: 0, white: 255, navy: 20, maroon: 40, gray: 128, grey: 128, silver: 192 };

/** Brightness (0 dark to 255 light) of a CSS colour, or null if it is not one this understands. */
function brightness(color: string | null | undefined): number | null {
  if (!color) return null;
  const value = color.trim().toLowerCase();
  if (value in NAMED) return NAMED[value];
  let rgb: number[] | null = null;
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(value)?.[1];
  if (hex) {
    const full = hex.length === 3 ? [...hex].map((c) => c + c).join('') : hex;
    rgb = [0, 2, 4].map((i) => parseInt(full.slice(i, i + 2), 16));
  } else {
    const fn = /^rgba?\(\s*(\d+)\s*[, ]\s*(\d+)\s*[, ]\s*(\d+)/.exec(value);
    if (fn) rgb = [Number(fn[1]), Number(fn[2]), Number(fn[3])];
  }
  return rgb ? 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2] : null;
}

function cellBrightness(cell: Element): number | null {
  const style = cell.getAttribute('style') ?? '';
  const fromStyle = /background(?:-color)?\s*:\s*([^;]+)/i.exec(style)?.[1];
  return brightness(fromStyle?.split(/\s+(?![^(]*\))/)[0]) ?? brightness(cell.getAttribute('bgcolor'));
}

/** Grids of dark and light table cells large enough to be a QR code. */
function tableGrids(doc: Document): boolean[][][] {
  const grids: boolean[][][] = [];
  for (const table of Array.from(doc.querySelectorAll('table'))) {
    const rows = Array.from(table.querySelectorAll('tr')).filter((tr) => tr.closest('table') === table);
    if (rows.length < MIN_SIDE || rows.length > MAX_SIDE) continue;
    const grid: boolean[][] = [];
    let dark = 0;
    let total = 0;
    for (const row of rows) {
      const cells = Array.from(row.children).filter((c) => /^(td|th)$/i.test(c.tagName));
      if (cells.length < MIN_SIDE || cells.length > MAX_SIDE) {
        grid.length = 0;
        break;
      }
      grid.push(
        cells.map((cell) => {
          const level = cellBrightness(cell);
          const isDark = level !== null && level < 128;
          if (isDark) dark++;
          total++;
          return isDark;
        }),
      );
    }
    // A QR code is roughly half dark; a layout table is almost all one shade.
    if (grid.length && dark / total > 0.15 && dark / total < 0.85) grids.push(grid);
  }
  return grids;
}

const BLOCK_ELEMENTS = /^(div|p|pre|tr|li|table|h[1-6]|blockquote|section|article|center)$/i;

/** The text of a document with a line break wherever the layout would start a new line. */
function textWithLines(node: Node, out: string[] = []): string[] {
  for (const child of Array.from(node.childNodes)) {
    if (child.nodeType === 3) {
      out.push(child.nodeValue ?? '');
    } else if (child.nodeType === 1) {
      const tag = (child as Element).tagName;
      if (/^(script|style)$/i.test(tag)) continue;
      if (/^br$/i.test(tag)) out.push('\n');
      const block = BLOCK_ELEMENTS.test(tag);
      if (block) out.push('\n');
      textWithLines(child, out);
      if (block) out.push('\n');
    }
  }
  return out;
}

const BLOCK_LINE = /^[█▀▄  ]{11,}$/;

/** Grids drawn with block characters: a full block, upper half, lower half, or a space per position. */
function blockCharacterGrids(doc: Document): boolean[][][] {
  if (!doc.body) return [];
  const lines = textWithLines(doc.body).join('').split('\n').map((line) => line.replace(/\r/g, ''));
  const grids: boolean[][][] = [];
  let run: string[] = [];
  const flush = () => {
    const drawn = run.filter((line) => /[█▀▄]/.test(line));
    if (drawn.length >= 10) {
      const grid: boolean[][] = [];
      for (const line of run) {
        const top: boolean[] = [];
        const bottom: boolean[] = [];
        for (const char of line) {
          top.push(char === '█' || char === '▀');
          bottom.push(char === '█' || char === '▄');
        }
        grid.push(top, bottom);
      }
      grids.push(grid);
    }
    run = [];
  };
  for (const line of lines) {
    if (BLOCK_LINE.test(line)) run.push(line);
    else if (line.trim() === '' && run.length) continue; // blank lines between rows are layout noise
    else flush();
  }
  flush();
  return grids;
}

/**
 * QR codes drawn in the email body without using a picture: out of coloured
 * table cells or block characters. This is done to hide the code from tools
 * that only look at images.
 */
export function bodyQrTexts(bodyHtml: string): string[] {
  if (!/<table|[█▀▄]/i.test(bodyHtml)) return [];
  const doc = new DOMParser().parseFromString(bodyHtml, 'text/html');
  const found = new Set<string>();
  for (const grid of tableGrids(doc)) {
    const text = readQr(gridToPixels(grid));
    if (text) found.add(text);
  }
  for (const grid of blockCharacterGrids(doc)) {
    // Characters are taller than wide; try both "one character per square" and "two per square".
    const text = readQr(gridToPixels(grid, 6, 6)) ?? readQr(gridToPixels(grid, 12, 6)) ?? readQr(gridToPixels(grid, 6, 3));
    if (text) found.add(text);
  }
  return [...found];
}
