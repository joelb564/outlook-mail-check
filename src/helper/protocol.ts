import type { Verdict } from '../types';

/** What the panel hands to the helper window. It goes no further than the helper on this PC. */
export interface HelperPayload {
  verdict: Verdict;
  files: { name: string; base64: string }[];
  domains: string[];
}

export type DefenderStatus = 'clean' | 'threat' | 'unavailable' | 'error';
export interface DefenderResult {
  status: DefenderStatus;
  threat: string | null;
}
export interface LookupResult {
  kind: 'file' | 'domain';
  value: string;
  status: 'found' | 'unknown' | 'not-checked' | 'error';
  malicious: number;
  suspicious: number;
  engines: number;
}
/** What the helper window hands back to the panel. */
export interface HelperResults {
  files: { name: string; sha256: string; defender: DefenderResult }[];
  lookupsConfigured: boolean;
  lookups: LookupResult[];
  /** What was seen while a file was open in the sandbox. */
  activity?: { name: string; findings: { severity: 'high' | 'suspicious'; text: string }[] }[];
}

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let at = 0; at < bytes.length; at += 0x8000) binary += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  return btoa(binary);
}

export function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Outlook passes messages between the panel and a window it opens as text,
 * and large messages are not reliable, so an email is sent in pieces.
 */
export function toChunks(payload: HelperPayload, size = 200_000): string[] {
  const text = JSON.stringify(payload);
  const count = Math.max(1, Math.ceil(text.length / size));
  return Array.from({ length: count }, (_, i) => JSON.stringify({ t: 'chunk', i, n: count, data: text.slice(i * size, (i + 1) * size) }));
}

export class Assembler {
  private parts: string[] = [];

  /** Returns the whole email once its last piece arrives, otherwise null. */
  add(message: string): HelperPayload | null {
    let chunk: { t?: unknown; i?: unknown; n?: unknown; data?: unknown };
    try {
      chunk = JSON.parse(message);
    } catch {
      return null;
    }
    if (chunk?.t !== 'chunk' || typeof chunk.i !== 'number' || typeof chunk.n !== 'number' || typeof chunk.data !== 'string') return null;
    if (chunk.i === 0) this.parts = [];
    if (chunk.i !== this.parts.length) {
      this.parts = [];
      return null;
    }
    this.parts.push(chunk.data);
    if (this.parts.length < chunk.n) return null;
    const text = this.parts.join('');
    this.parts = [];
    try {
      return JSON.parse(text) as HelperPayload;
    } catch {
      return null;
    }
  }
}
