import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { PANEL_POLICY, withPolicy } from '../site-policy';

const directive = (policy: string, name: string) =>
  policy.split(';').map((d) => d.trim()).find((d) => d.startsWith(`${name} `))?.slice(name.length + 1);

describe('the panel page security policy', () => {
  it('lets the panel contact nowhere', () => {
    expect(directive(PANEL_POLICY, 'default-src')).toBe("'none'");
    expect(directive(PANEL_POLICY, 'connect-src')).toBe("'none'");
    expect(directive(PANEL_POLICY, 'form-action')).toBe("'none'");
  });
  it("runs only the panel's own code and Microsoft's Office.js", () => {
    expect(directive(PANEL_POLICY, 'script-src')).toBe("'self' https://appsforoffice.microsoft.com");
  });
  it('is written into the page ahead of any script', () => {
    const page = withPolicy(readFileSync('taskpane.html', 'utf8'));
    const policy = page.indexOf('http-equiv="Content-Security-Policy"');
    expect(policy).toBeGreaterThan(-1);
    expect(policy).toBeLessThan(page.indexOf('<script'));
    expect(page).toContain(`content="${PANEL_POLICY}"`);
  });
  it('loads nothing from outside except Office.js', () => {
    const page = readFileSync('taskpane.html', 'utf8');
    const outside = [...page.matchAll(/(?:src|href)="(https?:[^"]+)"/g)].map((m) => m[1]);
    expect(outside).toEqual(['https://appsforoffice.microsoft.com/lib/1/hosted/office.js']);
  });
});

describe('the install page', () => {
  const page = readFileSync('public/index.html', 'utf8');
  it('has a security policy that allows no scripts at all', () => {
    const policy = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(page)?.[1] ?? '';
    expect(directive(policy, 'default-src')).toBe("'none'");
    expect(policy).not.toContain('script-src');
    expect(page).not.toContain('<script');
  });
  it('does not mention the Windows helper', () => {
    expect(page.toLowerCase()).not.toContain('helper');
  });
});

describe('the add-in manifest', () => {
  it('sends support requests to the install page, not the panel', () => {
    expect(readFileSync('manifest.template.xml', 'utf8')).toContain('<SupportUrl DefaultValue="{{BASE_URL}}/index.html"/>');
  });
});
