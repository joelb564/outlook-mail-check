import { unzipSync } from 'fflate';
import { MAX_ENTRY_BYTES } from './office';

const MAX_LINKS = 200;
const MAX_SCAN_BYTES = 30 * 1024 * 1024;
const MAX_PARTS = 400;
const latin1 = new TextDecoder('latin1');

const WEB_ADDRESS = /^https?:\/\//i;
/** Addresses that name a file format, not a place a reader is sent to. Every Office file carries some. */
const FORMAT_HOSTS = /^https?:\/\/(schemas\.microsoft\.com|schemas\.openxmlformats\.org|www\.w3\.org|purl\.org|purl\.oclc\.org|ns\.adobe\.com|www\.iec\.ch|iptc\.org|ns\.useplus\.org|xmlns\.com)\//i;

const unescapeXml = (text: string) =>
  text
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16) || 0x20))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(Number(dec) || 0x20))
    .replace(/&amp;/g, '&');

function collect(found: Set<string>, address: string): void {
  const trimmed = address.trim();
  if (found.size < MAX_LINKS && WEB_ADDRESS.test(trimmed) && !FORMAT_HOSTS.test(trimmed)) found.add(trimmed);
}

/**
 * Web addresses a modern Office file (Word, Excel, PowerPoint) sends its
 * reader to: clickable links, and links written as a field or a formula.
 * The file is read as data; nothing in it is opened or followed.
 */
export function officeLinks(bytes: Uint8Array): string[] {
  const found = new Set<string>();
  const wanted = /\.rels$|^word\/[^/]+\.xml$|^xl\/worksheets\/[^/]+\.xml$/i;
  let parts: Record<string, Uint8Array> = {};
  let taken = 0;
  try {
    parts = unzipSync(bytes, { filter: (entry) => wanted.test(entry.name) && entry.originalSize <= MAX_ENTRY_BYTES && taken++ < MAX_PARTS });
  } catch {
    return [];
  }
  const decoder = new TextDecoder();
  for (const [name, content] of Object.entries(parts)) {
    const text = decoder.decode(content);
    if (/\.rels$/i.test(name)) {
      for (const relationship of text.match(/<Relationship\b[^>]*>/g) ?? []) {
        if (!/Type\s*=\s*"[^"]*\/hyperlink"/i.test(relationship) || !/TargetMode\s*=\s*"External"/i.test(relationship)) continue;
        const target = /Target\s*=\s*"([^"]*)"/i.exec(relationship)?.[1];
        if (target) collect(found, unescapeXml(target));
      }
    } else if (/^word\//i.test(name)) {
      // A field's instruction can be split across several runs; join them before reading it.
      const instructions = [...text.matchAll(/<w:instrText\b[^>]*>([^<]*)<\/w:instrText>/g)].map((m) => m[1]).join('');
      for (const match of unescapeXml(instructions).matchAll(/HYPERLINK\s+"([^"]+)"/gi)) collect(found, match[1]);
    } else {
      for (const formula of text.matchAll(/<f\b[^>]*>([^<]*)<\/f>/g)) {
        for (const match of unescapeXml(formula[1]).matchAll(/HYPERLINK\s*\(\s*"([^"]+)"/gi)) collect(found, match[1]);
      }
    }
  }
  return [...found];
}

const tidy = (address: string) => address.replace(/[.,;:!?)\]}'"]+$/, '');

/**
 * Web addresses written anywhere in an older Office file (.doc, .xls, .ppt).
 * These formats keep link addresses as plain text, in one of two spellings.
 */
export function legacyOfficeLinks(bytes: Uint8Array): string[] {
  const found = new Set<string>();
  const text = latin1.decode(bytes.subarray(0, MAX_SCAN_BYTES));
  for (const match of text.matchAll(/https?:\/\/[\x21-\x7e]{4,2000}/gi)) collect(found, tidy(match[0].split(/["<>\\^`{|}]/)[0]));
  // The same, stored with a zero byte after every character.
  for (const match of text.matchAll(/h\0t\0t\0p\0(?:s\0)?:\0\/\0\/\0(?:[\x21-\x7e]\0){4,2000}/gi)) {
    collect(found, tidy(match[0].replace(/\0/g, '').split(/["<>\\^`{|}]/)[0]));
  }
  return [...found];
}

/** Web addresses of the links in a rich-text file. */
export function rtfLinks(bytes: Uint8Array): string[] {
  const found = new Set<string>();
  const text = latin1.decode(bytes.subarray(0, MAX_SCAN_BYTES));
  for (const match of text.matchAll(/HYPERLINK\s+(?:\\[a-z]\s+)*"([^"]{1,2000})"/gi)) collect(found, match[1].replace(/\\\\/g, '\\'));
  return [...found];
}

const MAX_TEXT_BYTES = 2 * 1024 * 1024;

/** File endings whose contents are ordinary text a person reads, where a web address may be written out. */
export const TEXT_LINK_EXT = new Set(['txt', 'csv', 'tsv', 'log', 'md', 'json', 'vcf', 'rst', 'yml', 'yaml', 'ini', 'cfg', 'conf', 'tex']);

/**
 * Web addresses written out in a plain text file. Nothing runs when such a
 * file is opened, but a reader can still be told to follow a link in it.
 */
export function textFileLinks(bytes: Uint8Array, commaSeparated = false): string[] {
  const head = bytes.subarray(0, MAX_TEXT_BYTES);
  // Windows often saves text with two bytes per character, marked by its first two bytes.
  const encoding = head[0] === 0xff && head[1] === 0xfe ? 'utf-16le' : head[0] === 0xfe && head[1] === 0xff ? 'utf-16be' : 'utf-8';
  const text = new TextDecoder(encoding, { fatal: false }).decode(head);
  const found = new Set<string>();
  const address = commaSeparated ? /(?:https?:\/\/|(?<![\w@./-])www\.)[^\s<>"'`\\|,;]+/gi : /(?:https?:\/\/|(?<![\w@./-])www\.)[^\s<>"'`\\|]+/gi;
  for (const match of text.matchAll(address)) {
    const written = tidy(match[0]);
    collect(found, /^www\./i.test(written) ? `http://${written}` : written);
  }
  return [...found];
}
