/**
 * Reads what a shortcut file points at. Shortcuts are the commonest way to
 * make a harmless-looking attachment run a command, so the report shows the
 * command itself. The file is only read as bytes; nothing is resolved or run.
 */
export interface Shortcut {
  /** Windows shortcut: the program and arguments it would start. */
  runs?: string;
  /** Internet shortcut: the address it opens. */
  url?: string;
  /** Internet shortcut: where its icon is loaded from, when that is another computer. */
  remoteIcon?: string;
}

const MAX_SHOWN = 240;

/** Make text from a file fit for display: no control characters, no padding, limited length. */
function tidy(text: string): string {
  const clean = text.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/g, ' ').replace(/\s+/g, ' ').trim();
  return clean.length > MAX_SHOWN ? `${clean.slice(0, MAX_SHOWN)}…` : clean;
}

function readInternetShortcut(text: string): Shortcut | null {
  const value = (key: string) => new RegExp(`^\\s*${key}\\s*=\\s*(.+?)\\s*$`, 'im').exec(text)?.[1];
  const url = value('URL');
  if (!url) return null;
  const icon = value('IconFile');
  const remote = icon && /^(\\\\|\/\/|[a-z][a-z0-9+.-]*:\/\/)/i.test(icon) ? icon : undefined;
  return { url: tidy(url), ...(remote ? { remoteIcon: tidy(remote) } : {}) };
}

const HAS_ID_LIST = 0x01;
const HAS_LINK_INFO = 0x02;
const IS_UNICODE = 0x80;
/** Name, relative path, working folder, arguments, icon location: stored in this order when present. */
const STRING_FLAGS = [0x04, 0x08, 0x10, 0x20, 0x40];
const ENVIRONMENT_BLOCK = 0xa0000001;

function readWindowsShortcut(bytes: Uint8Array): Shortcut | null {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 76 || view.getUint32(0, true) !== 0x4c) return null;
  const flags = view.getUint32(20, true);
  const cString = (start: number): string => {
    let out = '';
    for (let i = start; i < bytes.length && bytes[i] !== 0 && out.length < 1024; i++) out += String.fromCharCode(bytes[i]);
    return out;
  };

  try {
    let pos = 76;
    if (flags & HAS_ID_LIST) pos += 2 + view.getUint16(pos, true);

    let target = '';
    if (flags & HAS_LINK_INFO) {
      const size = view.getUint32(pos, true);
      if (size < 28 || pos + size > bytes.length) return null;
      if (view.getUint32(pos + 8, true) & 1) {
        target = cString(pos + view.getUint32(pos + 16, true)) + cString(pos + view.getUint32(pos + 24, true));
      }
      pos += size;
    }

    const strings: string[] = [];
    for (const flag of STRING_FLAGS) {
      if (!(flags & flag)) {
        strings.push('');
        continue;
      }
      const count = view.getUint16(pos, true);
      pos += 2;
      const length = flags & IS_UNICODE ? count * 2 : count;
      if (pos + length > bytes.length) return null;
      const chunk = bytes.subarray(pos, pos + length);
      strings.push(flags & IS_UNICODE ? new TextDecoder('utf-16le').decode(chunk) : String.fromCharCode(...chunk));
      pos += length;
    }
    const [, relativePath, , args] = strings;

    // Extra blocks: one of them can name the program through a variable such as %ComSpec%.
    while (!target && pos + 8 <= bytes.length) {
      const size = view.getUint32(pos, true);
      if (size < 8 || pos + size > bytes.length) break;
      if (view.getUint32(pos + 4, true) === ENVIRONMENT_BLOCK) target = cString(pos + 8);
      pos += size;
    }

    const runs = tidy([target || relativePath, args].filter(Boolean).join(' '));
    return runs ? { runs } : null;
  } catch {
    // Offsets pointing outside the file: a damaged or deliberately broken shortcut.
    return null;
  }
}

/** What a shortcut file would run or open, or null if it is not a readable shortcut. */
export function readShortcut(name: string, bytes: Uint8Array): Shortcut | null {
  if (bytes.length >= 4 && bytes[0] === 0x4c && bytes[1] === 0 && bytes[2] === 0 && bytes[3] === 0) return readWindowsShortcut(bytes);
  const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 8192));
  if (/\.(url|website)$/i.test(name) || /^\s*\[(InternetShortcut|\{000214A0-)/im.test(head)) return readInternetShortcut(head);
  return null;
}
