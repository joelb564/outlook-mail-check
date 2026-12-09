export type ProbeResult = 'worked' | 'blocked' | 'bad-key';

const MESSAGES: Record<ProbeResult, string> = {
  worked: 'Worked: direct lookups are possible from this Outlook.',
  blocked: 'Blocked by the browser: lookups need the Windows helper.',
  'bad-key': 'VirusTotal rejected the key.',
};

/**
 * Try one VirusTotal lookup straight from the panel. Only the fixed domain
 * "example.com" is sent, never anything from an email.
 */
export async function probeVirusTotal(apiKey: string): Promise<ProbeResult> {
  try {
    const response = await fetch('https://www.virustotal.com/api/v3/domains/example.com', {
      method: 'GET',
      headers: { 'x-apikey': apiKey },
    });
    // 429 means the key's quota is used up, which still proves the call got through.
    if (response.status === 200 || response.status === 429) return 'worked';
    return 'bad-key';
  } catch {
    // Browsers surface a cross-origin refusal as a network error.
    return 'blocked';
  }
}

/** Add the collapsed "Advanced" section. The key stays in the field only and is never saved. */
export function mountVirusTotalTest(host: HTMLElement): void {
  const details = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Advanced';

  const label = document.createElement('label');
  label.textContent = 'VirusTotal key (used once, not saved)';
  const input = document.createElement('input');
  input.type = 'password';
  input.autocomplete = 'off';
  label.append(input);

  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = 'Test direct VirusTotal lookup';

  const result = document.createElement('p');
  result.className = 'vt-result';

  button.addEventListener('click', async () => {
    const key = input.value.trim();
    if (!key) {
      result.textContent = 'Paste a VirusTotal key first.';
      return;
    }
    button.disabled = true;
    result.textContent = 'Testing…';
    result.textContent = MESSAGES[await probeVirusTotal(key)];
    button.disabled = false;
  });

  details.append(summary, label, button, result);
  host.replaceChildren(details);
}
