/**
 * The panel page's content security policy: the browser's own enforcement of
 * "nothing leaves the device". The page may run its own code and Microsoft's
 * Office.js, and may not send a request anywhere. Reading the email goes
 * through Outlook itself, not the network, so the panel needs no connections.
 */
export const PANEL_POLICY = [
  "default-src 'none'",
  "script-src 'self' https://appsforoffice.microsoft.com",
  // Office.js adds small style blocks of its own, and the page's styles are written in the page.
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

/** Write the policy into the page, ahead of everything else in its head. */
export function withPolicy(html: string): string {
  return html.replace('<meta charset="utf-8" />', `<meta charset="utf-8" />\n    <meta http-equiv="Content-Security-Policy" content="${PANEL_POLICY}" />`);
}
