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
  /** For kind 'item': the attached email (.eml text) or invitation (.ics text), when Outlook provides it. */
  text?: string;
  itemFormat?: 'eml' | 'ics';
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

/** One link in the email: what the reader sees, and where it really goes. */
export interface LinkTarget {
  /** Visible link text; empty for an image or button. */
  text: string;
  /** Real destination, with any redirect wrapper removed. */
  url: string;
  host: string;
  /** Host of the redirect service the link passes through, if any. */
  via?: string;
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
  /** Every distinct link, in the order it appears. */
  links: LinkTarget[];
}
