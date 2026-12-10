// The helper window. Outlook opens it as its own window, because a browser
// only lets a top-level page (not a panel framed inside Outlook) ask for
// permission to reach a program on this PC.
import { HelperClient, type ActivityReading, type Health } from './client';
import { Assembler, fromBase64, type HelperPayload, type HelperResults } from './protocol';
import { renderHelper, type FileRow, type HelperState } from './view';
import { watchActivity } from './watch';

const client = new HelperClient();
const assembler = new Assembler();
let root: HTMLElement;
let state: HelperState = { phase: 'connecting' };
let health: Health | null = null;
let payload: HelperPayload | null = null;
let runId = 0;
/** The last results sent to the panel, so sandbox findings can be added to them. */
let lastResults: HelperResults | null = null;
let watching: { stop(): void } | null = null;

function show(next: HelperState): void {
  state = next;
  renderHelper(root, state, { retry: () => void connect(), openSafely: (sha256, name) => void openSafely(sha256, name) });
}

function tellPanel(message: unknown): void {
  try {
    Office.context.ui.messageParent(JSON.stringify(message));
  } catch {
    // Opened outside Outlook: there is no panel to tell.
  }
}

async function connect(): Promise<void> {
  show({ phase: 'connecting' });
  health = await client.health();
  if (!health) show({ phase: 'unreachable' });
  else if (payload) void run(health, payload);
  else show({ phase: 'waiting', health });
}

async function run(current: Health, email: HelperPayload): Promise<void> {
  const mine = ++runId;
  watching?.stop();
  lastResults = null;
  const files: FileRow[] = email.files.map((f) => ({ name: f.name, sha256: null, defender: null, opened: null }));
  const draw = (working: boolean, lookupsConfigured = true, lookups: HelperResults['lookups'] = []) => {
    if (mine === runId) show({ phase: 'ready', health: current, verdict: email.verdict, files, working, lookupsConfigured, lookups });
  };
  draw(true);

  for (const [index, file] of email.files.entries()) {
    const result = await client.scan(fromBase64(file.base64));
    files[index] = { ...files[index], sha256: result.sha256, defender: result.defender };
    draw(true);
  }

  const hashes = files.flatMap((f) => (f.sha256 ? [f.sha256] : []));
  const looked = current.virusTotal ? await client.lookup(hashes, email.domains) : { configured: false, results: [] };
  draw(false, looked.configured, looked.results);

  const results: HelperResults = {
    files: files.flatMap((f) => (f.sha256 && f.defender ? [{ name: f.name, sha256: f.sha256, defender: f.defender }] : [])),
    lookupsConfigured: looked.configured,
    lookups: looked.results,
  };
  if (mine === runId) {
    lastResults = results;
    tellPanel({ t: 'results', results });
  }
}

function noteActivity(sha256: string, name: string, reading: ActivityReading): void {
  if (state.phase !== 'ready') return;
  show({ ...state, files: state.files.map((f) => (f.sha256 === sha256 ? { ...f, activity: reading } : f)) });
  if (!lastResults) return;
  // Sent whole each time: the panel replaces what the helper told it before.
  lastResults = { ...lastResults, activity: reading.findings.length ? [{ name, findings: reading.findings }] : [] };
  tellPanel({ t: 'results', results: lastResults });
}

async function openSafely(sha256: string, name: string): Promise<void> {
  const outcome = await client.openSafely(sha256, name);
  if (state.phase !== 'ready') return;
  show({ ...state, files: state.files.map((f) => (f.sha256 === sha256 ? { ...f, opened: outcome, activity: null } : f)) });
  if (outcome !== 'started') return;
  watching?.stop();
  watching = watchActivity(client, sha256, (reading) => noteActivity(sha256, name, reading));
}

Office.onReady(() => {
  const found = document.getElementById('app');
  if (!found) return;
  root = found;
  try {
    Office.context.ui.addHandlerAsync(Office.EventType.DialogParentMessageReceived, (arg: { message: string }) => {
      const email = assembler.add(arg.message);
      if (!email) return;
      payload = email;
      if (health) void run(health, email);
    });
  } catch {
    // Opened outside Outlook: only the connection test is useful.
  }
  tellPanel({ t: 'ready' });
  void connect();
});
