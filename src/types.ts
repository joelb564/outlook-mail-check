export type Severity = 'high' | 'suspicious' | 'info';
export type Area = 'sender' | 'links' | 'attachment';

export interface Finding {
  id: string;
  severity: Severity;
  area: Area;
  /** What the finding is about: an attachment name or a link host. */
  subject?: string;
  /** One plain-language sentence. */
  reason: string;
}

export interface AttachmentInput {
  name: string;
  size: number;
  isInline: boolean;
  kind: 'file' | 'cloud' | 'item';
  /** Present for kind 'file' when Outlook handed the content over. */
  bytes?: Uint8Array;
  /** Present for kind 'cloud'. */
  url?: string;
  /** Why bytes are missing. */
  error?: string;
}

export interface EmailInput {
  from: { name: string; address: string };
  replyTo: string[];
  subject: string;
  /** Raw internet headers, or null when Outlook cannot provide them. */
  headers: string | null;
  bodyHtml: string;
  attachments: AttachmentInput[];
}

export type Verdict = 'high-risk' | 'suspicious' | 'no-problems';

export interface NotChecked {
  subject: string;
  reason: string;
}

export interface Report {
  verdict: Verdict;
  findings: Finding[];
  notChecked: NotChecked[];
  hashes: { name: string; sha256: string }[];
  /** Distinct registrable domains of the links in the email. */
  domains: string[];
}
