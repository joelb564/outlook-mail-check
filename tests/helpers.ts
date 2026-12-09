import type { EmailInput } from '../src/types';

export const PASS_HEADERS =
  'Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\r\n';

export function makeEmail(overrides: Partial<EmailInput> = {}): EmailInput {
  return {
    from: { name: 'Alice Example', address: 'alice@example.com' },
    replyTo: [],
    subject: 'Hello',
    headers: PASS_HEADERS,
    bodyHtml: '<p>Hi</p>',
    attachments: [],
    ...overrides,
  };
}

export const ids = (findings: { id: string }[]) => findings.map((f) => f.id);
