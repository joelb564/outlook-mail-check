import type { AttachmentInput, Finding } from '../types';

/** Only the start of a file is searched; active content in a real page appears early. */
const MAX_SCAN_BYTES = 2 * 1024 * 1024;

const ACTIVE_CONTENT = [
  /<script[\s>]/i,
  /\bjavascript\s*:/i,
  /<meta[^>]+http-equiv\s*=\s*["']?refresh/i,
  /<(iframe|embed|object)[\s>]/i,
  /\son(load|error|click|mouseover|begin)\s*=/i,
  /<input[^>]+type\s*=\s*["']?password/i,
  /<foreignObject[\s>]/i,
];

/**
 * Code or sign-in traps inside a web page or SVG image attachment. These
 * run in the browser the moment the file is opened ("HTML smuggling").
 * The file is read as text and never rendered.
 */
export function checkHtmlFile(att: AttachmentInput): Finding[] {
  const bytes = (att.bytes ?? new Uint8Array()).subarray(0, MAX_SCAN_BYTES);
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (!ACTIVE_CONTENT.some((pattern) => pattern.test(text))) return [];
  return [
    {
      id: 'html-script',
      severity: 'high',
      area: 'attachment',
      subject: att.name,
      reason: 'Contains code, a redirect or a password box that would act as soon as the file is opened in a browser.',
    },
  ];
}
