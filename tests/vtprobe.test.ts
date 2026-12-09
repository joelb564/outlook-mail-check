import { afterEach, describe, expect, it, vi } from 'vitest';
import { probeVirusTotal } from '../src/vtprobe';

afterEach(() => vi.unstubAllGlobals());

const stub = (impl: (url: string, init?: RequestInit) => Promise<unknown>) => {
  const fn = vi.fn(impl);
  vi.stubGlobal('fetch', fn);
  return fn;
};

describe('probeVirusTotal', () => {
  it('reports blocked when the browser refuses the request', async () => {
    stub(() => Promise.reject(new TypeError('Failed to fetch')));
    expect(await probeVirusTotal('k')).toBe('blocked');
  });
  it('reports a rejected key', async () => {
    stub(() => Promise.resolve({ status: 401 }));
    expect(await probeVirusTotal('k')).toBe('bad-key');
  });
  it('reports success', async () => {
    stub(() => Promise.resolve({ status: 200 }));
    expect(await probeVirusTotal('k')).toBe('worked');
  });
  it('counts a quota response as success, since the request got through', async () => {
    stub(() => Promise.resolve({ status: 429 }));
    expect(await probeVirusTotal('k')).toBe('worked');
  });
  it('sends only the example.com domain lookup with the key header', async () => {
    const fn = stub(() => Promise.resolve({ status: 200 }));
    await probeVirusTotal('my-key');
    expect(fn).toHaveBeenCalledTimes(1);
    const [url, init] = fn.mock.calls[0];
    expect(url).toBe('https://www.virustotal.com/api/v3/domains/example.com');
    expect((init?.headers as Record<string, string>)['x-apikey']).toBe('my-key');
    expect(init?.method ?? 'GET').toBe('GET');
  });
});

import { mountVirusTotalTest } from '../src/vtprobe';

describe('mountVirusTotalTest', () => {
  const mount = () => {
    const host = document.createElement('div');
    mountVirusTotalTest(host);
    return {
      host,
      input: host.querySelector('input') as HTMLInputElement,
      button: host.querySelector('button') as HTMLButtonElement,
      result: () => host.querySelector('.vt-result')?.textContent,
    };
  };
  const settle = () => new Promise((r) => setTimeout(r, 0));

  it('is collapsed under an Advanced heading with a masked key field', () => {
    const { host, input, button } = mount();
    expect(host.querySelector('details')?.open).toBe(false);
    expect(host.querySelector('summary')?.textContent).toBe('Advanced');
    expect(input.type).toBe('password');
    expect(button.textContent).toBe('Test direct VirusTotal lookup');
  });
  it('shows the blocked message', async () => {
    stub(() => Promise.reject(new TypeError('Failed to fetch')));
    const ui = mount();
    ui.input.value = 'k';
    ui.button.click();
    await settle();
    expect(ui.result()).toBe('Blocked by the browser: lookups need the Windows helper.');
  });
  it('shows the worked message', async () => {
    stub(() => Promise.resolve({ status: 200 }));
    const ui = mount();
    ui.input.value = 'k';
    ui.button.click();
    await settle();
    expect(ui.result()).toBe('Worked: direct lookups are possible from this Outlook.');
  });
  it('shows the rejected-key message', async () => {
    stub(() => Promise.resolve({ status: 401 }));
    const ui = mount();
    ui.input.value = 'k';
    ui.button.click();
    await settle();
    expect(ui.result()).toBe('VirusTotal rejected the key.');
  });
  it('asks for a key instead of sending an empty one', async () => {
    const fn = stub(() => Promise.resolve({ status: 200 }));
    const ui = mount();
    ui.button.click();
    await settle();
    expect(fn).not.toHaveBeenCalled();
    expect(ui.result()).toBe('Paste a VirusTotal key first.');
  });
});
