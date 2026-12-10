import { describe, expect, it, vi } from 'vitest';
import { HELPER_URL, HelperClient } from '../src/helper/client';
import { mergeHelperResults } from '../src/helper/findings';
import { Assembler, fromBase64, toBase64, toChunks, type HelperPayload, type HelperResults } from '../src/helper/protocol';
import { renderHelper, type HelperState } from '../src/helper/view';
import { watchActivity } from '../src/helper/watch';
import type { Report } from '../src/types';

const payload = (size = 10): HelperPayload => ({
  verdict: 'suspicious',
  files: [{ name: 'a.pdf', base64: toBase64(Uint8Array.from({ length: size }, (_, i) => i % 251)) }],
  domains: ['example.com'],
});

describe('passing the email to the helper window', () => {
  it('keeps file bytes intact through base64', () => {
    const bytes = Uint8Array.from({ length: 70000 }, (_, i) => (i * 7) % 256);
    expect(fromBase64(toBase64(bytes))).toEqual(bytes);
  });
  it('splits a large email into small messages and puts it back together', () => {
    const original = payload(500_000);
    const chunks = toChunks(original, 100_000);
    expect(chunks.length).toBeGreaterThan(5);
    expect(Math.max(...chunks.map((c) => c.length))).toBeLessThan(100_200);
    const assembler = new Assembler();
    const results = chunks.map((c) => assembler.add(c));
    expect(results.slice(0, -1).every((r) => r === null)).toBe(true);
    expect(results[results.length - 1]).toEqual(original);
  });
  it('ignores messages that are not part of an email', () => {
    const assembler = new Assembler();
    expect(assembler.add('hello')).toBeNull();
    expect(assembler.add('{"t":"other"}')).toBeNull();
    expect(assembler.add(toChunks(payload())[0])).toEqual(payload());
  });
  it('starts again when a new email begins part-way through an old one', () => {
    const assembler = new Assembler();
    assembler.add(toChunks(payload(300_000), 100_000)[0]);
    expect(assembler.add(toChunks(payload())[0])).toEqual(payload());
  });
});

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

describe('HelperClient', () => {
  it('talks only to this PC, and tells the browser so', async () => {
    const fetchFn = vi.fn(async () => json({ name: 'mail-check-helper', version: '0.1.0', defender: true, sandbox: 'ready', virusTotal: false }));
    const health = await new HelperClient(fetchFn).health();
    expect(HELPER_URL).toBe('http://127.0.0.1:47613');
    expect(fetchFn).toHaveBeenCalledWith('http://127.0.0.1:47613/health', expect.objectContaining({ targetAddressSpace: 'loopback', credentials: 'omit' }));
    expect(health?.sandbox).toBe('ready');
  });
  it('reports the helper as absent when nothing answers', async () => {
    expect(await new HelperClient(async () => { throw new TypeError('Failed to fetch'); }).health()).toBeNull();
  });
  it('does not mistake some other program on that port for the helper', async () => {
    expect(await new HelperClient(async () => json({ hello: 'world' })).health()).toBeNull();
    expect(await new HelperClient(async () => new Response('nope', { status: 403 })).health()).toBeNull();
  });
  it('sends a file for scanning as raw bytes', async () => {
    const fetchFn = vi.fn(async () => json({ sha256: 'ab'.repeat(32), defender: { status: 'threat', threat: 'Virus:DOS/EICAR_Test_File' } }));
    const result = await new HelperClient(fetchFn).scan(Uint8Array.from([1, 2, 3]));
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://127.0.0.1:47613/scan');
    expect(init.method).toBe('POST');
    expect(new Uint8Array(init.body as ArrayBuffer)).toEqual(Uint8Array.from([1, 2, 3]));
    expect(result.defender).toEqual({ status: 'threat', threat: 'Virus:DOS/EICAR_Test_File' });
  });
  it('treats a failed scan as an error, never as a pass', async () => {
    const result = await new HelperClient(async () => new Response('', { status: 500 })).scan(Uint8Array.from([1]));
    expect(result.defender.status).toBe('error');
  });
  it('asks for lookups by fingerprint and site name only', async () => {
    const fetchFn = vi.fn(async () => json({ configured: true, results: [] }));
    await new HelperClient(fetchFn).lookup(['ab'.repeat(32)], ['example.com']);
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://127.0.0.1:47613/lookup');
    expect(JSON.parse(init.body as string)).toEqual({ hashes: ['ab'.repeat(32)], domains: ['example.com'] });
  });
  it.each([
    [200, 'started'],
    [409, 'already-open'],
    [501, 'not-enabled'],
    [404, 'missing'],
    [500, 'error'],
  ])('reports what happened when asked to open a file safely (%i)', async (status, expected) => {
    const fetchFn = vi.fn(async () => json({ started: true }, status));
    expect(await new HelperClient(fetchFn).openSafely('ab'.repeat(32), 'Invoice March.pdf')).toBe(expected);
    expect((fetchFn.mock.calls[0] as unknown as [string])[0]).toBe(`http://127.0.0.1:47613/open-safely?sha256=${'ab'.repeat(32)}&name=Invoice%20March.pdf`);
  });
});

const report = (): Report => ({ verdict: 'no-problems', findings: [], notChecked: [], hashes: [{ name: 'a.pdf', sha256: 'ab'.repeat(32) }], domains: ['example.com'], links: [] });
const results = (over: Partial<HelperResults> = {}): HelperResults => ({ files: [], lookupsConfigured: true, lookups: [], ...over });

describe('mergeHelperResults', () => {
  it('raises the verdict when Defender names a threat', () => {
    const merged = mergeHelperResults(report(), results({ files: [{ name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'threat', threat: 'Trojan:Win32/Test' } }] }));
    expect(merged.verdict).toBe('high-risk');
    expect(merged.findings).toEqual([{ id: 'defender-threat', severity: 'high', area: 'attachment', subject: 'a.pdf', reason: 'Microsoft Defender identifies this file as Trojan:Win32/Test.' }]);
  });
  it('adds nothing for a file Defender found nothing in', () => {
    const merged = mergeHelperResults(report(), results({ files: [{ name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'clean', threat: null } }] }));
    expect(merged).toEqual(report());
  });
  it('lists a failed Defender scan as not checked', () => {
    const merged = mergeHelperResults(report(), results({ files: [{ name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'error', threat: null } }] }));
    expect(merged.notChecked).toEqual([{ subject: 'a.pdf', reason: 'Microsoft Defender could not scan this file.' }]);
    expect(merged.verdict).toBe('no-problems');
  });
  it('grades a file by how many VirusTotal scanners flag it', () => {
    const file = (malicious: number, suspicious = 0) => mergeHelperResults(report(), results({ lookups: [{ kind: 'file', value: 'ab'.repeat(32), status: 'found', malicious, suspicious, engines: 70 }] }));
    expect(file(12).findings).toEqual([{ id: 'vt-file', severity: 'high', area: 'attachment', subject: 'a.pdf', reason: '12 of 70 security scanners on VirusTotal flag this file.' }]);
    expect(file(1).findings[0].severity).toBe('suspicious');
    expect(file(1).findings[0].reason).toBe('1 of 70 security scanners on VirusTotal flags this file.');
    expect(file(0, 2).findings[0].severity).toBe('suspicious');
    expect(file(0).findings).toEqual([]);
  });
  it('grades a site the same way, under links', () => {
    const merged = mergeHelperResults(report(), results({ lookups: [{ kind: 'domain', value: 'example.com', status: 'found', malicious: 5, suspicious: 0, engines: 90 }] }));
    expect(merged.findings).toEqual([{ id: 'vt-domain', severity: 'high', area: 'links', subject: 'example.com', reason: '5 of 90 security scanners on VirusTotal flag this site.' }]);
  });
  it('lists lookups that could not be made as not checked', () => {
    const merged = mergeHelperResults(report(), results({ lookups: [{ kind: 'domain', value: 'example.com', status: 'not-checked', malicious: 0, suspicious: 0, engines: 0 }, { kind: 'file', value: 'ab'.repeat(32), status: 'error', malicious: 0, suspicious: 0, engines: 0 }] }));
    expect(merged.notChecked).toEqual([
      { subject: 'example.com', reason: 'Not looked up on VirusTotal (the free key allows 4 lookups a minute).' },
      { subject: 'a.pdf', reason: 'The VirusTotal lookup failed.' },
    ]);
  });
  it('adds what was seen in the sandbox and raises the verdict', () => {
    const merged = mergeHelperResults(report(), results({ activity: [{ name: 'a.pdf', findings: [{ severity: 'high', text: 'The viewer started another program: cmd.exe' }, { severity: 'suspicious', text: 'A new program or script file appeared: C:\\x.exe' }] }] }));
    expect(merged.findings).toEqual([
      { id: 'sandbox-activity', severity: 'high', area: 'attachment', subject: 'a.pdf', reason: 'In the sandbox: The viewer started another program: cmd.exe' },
      { id: 'sandbox-activity', severity: 'suspicious', area: 'attachment', subject: 'a.pdf', reason: 'In the sandbox: A new program or script file appeared: C:\\x.exe' },
    ]);
    expect(merged.verdict).toBe('high-risk');
    expect(mergeHelperResults(merged, results({ activity: [] })).findings).toEqual([]);
  });
  it('does not add the same result twice when the helper is used again', () => {
    const r = results({ files: [{ name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'threat', threat: null } }] });
    const twice = mergeHelperResults(mergeHelperResults(report(), r), r);
    expect(twice.findings).toHaveLength(1);
    expect(twice.findings[0].reason).toBe('Microsoft Defender identifies this file as a threat.');
  });
});

describe('reading what happened in the sandbox', () => {
  const sha = 'ab'.repeat(32);
  it('asks the helper about one file by its fingerprint', async () => {
    const fetchFn = vi.fn(async () => json({ status: 'watching', seconds: 12, findings: [{ severity: 'high', text: 'The viewer started another program: cmd.exe' }] }));
    const reading = await new HelperClient(fetchFn).activity(sha);
    expect(fetchFn).toHaveBeenCalledWith(`http://127.0.0.1:47613/activity?sha256=${sha}`, expect.objectContaining({ targetAddressSpace: 'loopback' }));
    expect(reading).toEqual({ status: 'watching', seconds: 12, findings: [{ severity: 'high', text: 'The viewer started another program: cmd.exe' }] });
  });
  it('gives nothing when the helper has no log for that file or answers oddly', async () => {
    expect(await new HelperClient(async () => new Response('', { status: 404 })).activity(sha)).toBeNull();
    expect(await new HelperClient(async () => json({ status: 'dancing', findings: [] })).activity(sha)).toBeNull();
    expect(await new HelperClient(async () => json({ status: 'watching', findings: 'no' })).activity(sha)).toBeNull();
    expect(await new HelperClient(async () => { throw new TypeError('Failed to fetch'); }).activity(sha)).toBeNull();
  });
  it('drops findings that are not in the expected form and treats an unknown severity as suspicious', async () => {
    const reading = await new HelperClient(async () => json({ status: 'finished', seconds: 'x', findings: [{ severity: 'catastrophic', text: 'a' }, { text: 5 }, null] })).activity(sha);
    expect(reading).toEqual({ status: 'finished', seconds: 0, findings: [{ severity: 'suspicious', text: 'a' }] });
  });

  const reading = (status: 'starting' | 'watching' | 'finished' | 'unavailable') => ({ status, seconds: 1, findings: [] });
  const watch = async (answers: (ReturnType<typeof reading> | null)[]) => {
    const seen: string[] = [];
    let asked = 0;
    const client = { activity: async () => answers[Math.min(asked++, answers.length - 1)] };
    await watchActivity(client, sha, (r) => seen.push(r.status), async () => {}).done;
    return { seen, asked };
  };
  it('keeps asking until the sandbox has been closed', async () => {
    const { seen } = await watch([reading('starting'), reading('watching'), reading('watching'), reading('finished'), reading('finished')]);
    expect(seen).toEqual(['starting', 'watching', 'watching', 'finished']);
  });
  it('stops when no log is coming', async () => {
    expect((await watch([reading('starting'), reading('unavailable'), reading('watching')])).seen).toEqual(['starting', 'unavailable']);
  });
  it('gives up after the helper stops answering several times in a row, but not after one miss', async () => {
    expect((await watch([reading('watching'), null, reading('watching'), reading('finished')])).seen).toEqual(['watching', 'watching', 'finished']);
    const silent = await watch([reading('watching'), null]);
    expect(silent.seen).toEqual(['watching']);
    expect(silent.asked).toBe(6);
  });
  it('stops when told to', async () => {
    const seen: string[] = [];
    let release = () => {};
    const watching = watchActivity({ activity: async () => reading('watching') }, sha, (r) => seen.push(r.status), () => new Promise<void>((resolve) => { release = resolve; }));
    await Promise.resolve();
    await Promise.resolve();
    watching.stop();
    release();
    await watching.done;
    expect(seen).toEqual(['watching']);
  });
});

describe('renderHelper', () => {
  const health = { name: 'mail-check-helper', version: '0.1.0', defender: true, sandbox: 'ready' as const, virusTotal: true };
  const draw = (state: HelperState, openSafely = vi.fn()) => {
    const root = document.createElement('div');
    renderHelper(root, state, { retry: vi.fn(), openSafely });
    return { root, openSafely };
  };
  const ready = (over: Partial<Extract<HelperState, { phase: 'ready' }>> = {}): HelperState => ({
    phase: 'ready', health, verdict: 'no-problems', working: false, lookupsConfigured: true, lookups: [],
    files: [{ name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'clean', threat: null }, opened: null }], ...over,
  });

  it('explains what to do when the helper does not answer', () => {
    const { root } = draw({ phase: 'unreachable' });
    expect(root.textContent).toContain('Could not reach the Mail Check helper');
    expect(root.querySelector('a')?.getAttribute('href')).toBe('https://github.com/joelb564/outlook-mail-check/releases/latest');
    expect(root.querySelector('button')?.textContent).toBe('Try again');
  });
  it('never calls a file safe or clean', () => {
    const { root } = draw(ready());
    expect(root.textContent).toContain('Microsoft Defender: nothing found');
    expect(root.textContent).not.toMatch(/\b(safe|clean)\b/i);
    expect(root.textContent).toContain('cannot prove');
  });
  it('shows an attachment name as text, never as markup', () => {
    const { root } = draw(ready({ files: [{ name: '<img src=x onerror=alert(1)>.pdf', sha256: 'ab'.repeat(32), defender: { status: 'clean', threat: null }, opened: null }] }));
    expect(root.querySelector('img')).toBeNull();
    expect(root.textContent).toContain('<img src=x onerror=alert(1)>.pdf');
  });
  it('opens a file in the sandbox on one click when nothing was found', () => {
    const { root, openSafely } = draw(ready());
    const button = [...root.querySelectorAll('button')].find((b) => b.textContent === 'Open safely in Windows Sandbox')!;
    button.click();
    expect(openSafely).toHaveBeenCalledWith('ab'.repeat(32), 'a.pdf');
  });
  it.each([
    ['the email is high risk', ready({ verdict: 'high-risk' })],
    ['Defender names a threat', ready({ files: [{ name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'threat', threat: 'X' }, opened: null }] })],
  ])('asks twice before opening when %s', (_label, state) => {
    const { root, openSafely } = draw(state);
    const button = [...root.querySelectorAll('button')].find((b) => b.textContent === 'Open safely in Windows Sandbox')!;
    button.click();
    expect(openSafely).not.toHaveBeenCalled();
    expect(button.textContent).toBe('Open anyway, in the sandbox');
    expect(root.textContent).toContain('flagged as dangerous');
    button.click();
    expect(openSafely).toHaveBeenCalledTimes(1);
  });
  it('offers no open button when the sandbox is not turned on, and says how to turn it on', () => {
    const { root } = draw(ready({ health: { ...health, sandbox: 'not-enabled' } }));
    expect([...root.querySelectorAll('button')].some((b) => b.textContent?.includes('Open'))).toBe(false);
    expect(root.textContent).toContain('Windows Sandbox is not turned on');
  });
  it('says so when VirusTotal lookups are off', () => {
    const { root } = draw(ready({ lookupsConfigured: false }));
    expect(root.textContent).toContain('VirusTotal lookups are off');
  });
  it('says what happened after an open request', () => {
    const file = { name: 'a.pdf', sha256: 'ab'.repeat(32), defender: { status: 'clean' as const, threat: null } };
    expect(draw(ready({ files: [{ ...file, opened: 'started' }] })).root.textContent).toContain('Windows Sandbox is starting');
    expect(draw(ready({ files: [{ ...file, opened: 'already-open' }] })).root.textContent).toContain('Close the sandbox that is already open');
  });

  const opened = (activity: NonNullable<Extract<HelperState, { phase: 'ready' }>['files'][number]['activity']>, name = 'a.pdf') =>
    draw(ready({ files: [{ name, sha256: 'ab'.repeat(32), defender: { status: 'clean', threat: null }, opened: 'started', activity }] })).root;
  it('says it is watching while the sandbox is open', () => {
    const root = opened({ status: 'watching', seconds: 45, findings: [] });
    expect(root.textContent).toContain('Watching what happens in the sandbox. Nothing unusual so far (45 seconds).');
    expect(root.textContent).not.toContain('Windows Sandbox is starting');
  });
  it('lists what was seen in the sandbox, as text', () => {
    const root = opened({ status: 'watching', seconds: 130, findings: [{ severity: 'high', text: 'The viewer started another program: <b>cmd.exe</b>' }] });
    expect(root.textContent).toContain('Seen in the sandbox:');
    expect(root.querySelector('b')).toBeNull();
    expect(root.querySelector('li.bad')?.textContent).toBe('The viewer started another program: <b>cmd.exe</b>');
  });
  it('never calls a quiet run safe', () => {
    const root = opened({ status: 'finished', seconds: 150, findings: [] });
    expect(root.textContent).toContain('Nothing unusual was recorded while the file was open (2 minutes).');
    expect(root.textContent).toContain('does not prove the file is harmless');
    expect(root.textContent).not.toMatch(/\b(safe|clean)\b/i);
  });
  it('says so when the sandbox sent no log', () => {
    expect(opened({ status: 'unavailable', seconds: 0, findings: [] }).textContent).toContain('The sandbox did not send back a log');
  });
  it('says how to get office documents shown when there is no document viewer', () => {
    const file = { name: 'report.docx', sha256: 'ab'.repeat(32), defender: { status: 'clean' as const, threat: null }, opened: null };
    expect(draw(ready({ files: [file], health: { ...health, viewer: false } })).root.textContent).toContain('Add document viewer');
    expect(draw(ready({ files: [file], health: { ...health, viewer: true } })).root.textContent).not.toContain('Add document viewer');
    expect(draw(ready({ health: { ...health, viewer: false } })).root.textContent).not.toContain('Add document viewer');
  });
  it('says a program or script is only shown in its folder, not started', () => {
    const file = { name: 'setup.exe', sha256: 'ab'.repeat(32), defender: { status: 'clean' as const, threat: null }, opened: null };
    expect(draw(ready({ files: [file] })).root.textContent).toContain('shown in its folder inside the sandbox and not started');
  });
});
