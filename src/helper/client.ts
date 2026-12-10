import type { DefenderResult, LookupResult } from './protocol';

/** The helper listens on this PC only. 127.0.0.1 always means "this computer". */
export const HELPER_URL = 'http://127.0.0.1:47613';

export interface Health {
  name: string;
  version: string;
  defender: boolean;
  sandbox: 'ready' | 'running' | 'not-enabled';
  virusTotal: boolean;
  /** LibreOffice is there to show office documents. Missing from helpers older than 0.2. */
  viewer?: boolean;
}
export interface ActivityFinding {
  severity: 'high' | 'suspicious';
  text: string;
}
/** What the sandbox has logged for the file it was opened for. */
export interface ActivityReading {
  status: 'starting' | 'watching' | 'finished' | 'unavailable';
  /** How long the file has been open. */
  seconds: number;
  findings: ActivityFinding[];
}
const ACTIVITY_STATUSES = ['starting', 'watching', 'finished', 'unavailable'];
export type OpenOutcome = 'started' | 'already-open' | 'not-enabled' | 'missing' | 'error';
type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export class HelperClient {
  constructor(
    private readonly fetchFn: Fetch = (url, init) => fetch(url, init),
    private readonly base = HELPER_URL,
  ) {}

  private send(path: string, init: RequestInit = {}): Promise<Response> {
    // targetAddressSpace tells the browser this request is meant for this PC,
    // which is what lets it ask the user for permission.
    return this.fetchFn(this.base + path, { ...init, mode: 'cors', credentials: 'omit', cache: 'no-store', targetAddressSpace: 'loopback' } as RequestInit);
  }

  /** The helper's status, or null if no helper answers. */
  async health(): Promise<Health | null> {
    try {
      const response = await this.send('/health');
      if (!response.ok) return null;
      const body = (await response.json()) as Health;
      return body?.name === 'mail-check-helper' ? body : null;
    } catch {
      return null;
    }
  }

  async scan(bytes: Uint8Array): Promise<{ sha256: string | null; defender: DefenderResult }> {
    try {
      const body = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      const response = await this.send('/scan', { method: 'POST', body, headers: { 'content-type': 'application/octet-stream' } });
      if (response.ok) return (await response.json()) as { sha256: string; defender: DefenderResult };
    } catch {
      // Reported as an error below.
    }
    return { sha256: null, defender: { status: 'error', threat: null } };
  }

  async lookup(hashes: string[], domains: string[]): Promise<{ configured: boolean; results: LookupResult[] }> {
    try {
      const response = await this.send('/lookup', { method: 'POST', body: JSON.stringify({ hashes, domains }), headers: { 'content-type': 'application/json' } });
      if (response.ok) return (await response.json()) as { configured: boolean; results: LookupResult[] };
    } catch {
      // Reported as errors below.
    }
    return { configured: true, results: [...hashes.map((value) => failed('file', value)), ...domains.map((value) => failed('domain', value))] };
  }

  /** Null if the helper has no log for this file, does not answer, or answers in a form this page does not know. */
  async activity(sha256: string): Promise<ActivityReading | null> {
    try {
      const response = await this.send(`/activity?sha256=${sha256}`);
      if (!response.ok) return null;
      const body = (await response.json()) as { status?: unknown; seconds?: unknown; findings?: unknown };
      if (typeof body?.status !== 'string' || !ACTIVITY_STATUSES.includes(body.status) || !Array.isArray(body.findings)) return null;
      const findings = (body.findings as unknown[]).flatMap((f): ActivityFinding[] => {
        const item = f as { severity?: unknown; text?: unknown } | null;
        return item && typeof item.text === 'string' ? [{ severity: item.severity === 'high' ? 'high' : 'suspicious', text: item.text }] : [];
      });
      return { status: body.status as ActivityReading['status'], seconds: typeof body.seconds === 'number' ? body.seconds : 0, findings };
    } catch {
      return null;
    }
  }

  async openSafely(sha256: string, name: string): Promise<OpenOutcome> {
    try {
      const response = await this.send(`/open-safely?sha256=${sha256}&name=${encodeURIComponent(name)}`, { method: 'POST' });
      if (response.ok) return 'started';
      return response.status === 409 ? 'already-open' : response.status === 501 ? 'not-enabled' : response.status === 404 ? 'missing' : 'error';
    } catch {
      return 'error';
    }
  }
}

const failed = (kind: 'file' | 'domain', value: string): LookupResult => ({ kind, value, status: 'error', malicious: 0, suspicious: 0, engines: 0 });
