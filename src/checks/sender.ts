import type { EmailInput, Finding } from '../types';
import { hasPunycode, registrableDomain } from '../domains';
import { BRANDS, type Brand } from './brands';

/** Brand names shorter than this are too close to ordinary words for fuzzy matching. */
const FUZZY_MIN_LENGTH = 6;

function unfold(headers: string): string {
  return headers.replace(/\r?\n[ \t]+/g, ' ');
}

/** The value of the first header with this name, or null. */
export function getHeader(headers: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = new RegExp(`^${escaped}:[ \\t]*(.*)$`, 'im').exec(unfold(headers));
  return match ? match[1].trim() : null;
}

export interface AuthResults {
  spf?: string;
  /** "pass" if any signature passed, otherwise the first result. */
  dkim?: string;
  dmarc?: string;
  /** Domain the SPF result was for (the envelope sender, not the From address). */
  spfDomain?: string;
  /** Domains whose DKIM signatures verified. */
  dkimPassDomains: string[];
  /** Microsoft's overall verdict, when present. */
  compauth?: string;
}

/**
 * The results the receiving mail server recorded when the email arrived.
 * Mail Check does not repeat these checks; only the receiving server saw
 * the connection the email came in on.
 */
export function parseAuthResults(headers: string): AuthResults | null {
  const value = getHeader(headers, 'Authentication-Results');
  if (value === null) return null;
  const pick = (method: string) => new RegExp(`\\b${method}=([a-z]+)`, 'i').exec(value)?.[1].toLowerCase();
  const out: AuthResults = { dkimPassDomains: [] };

  const spf = pick('spf');
  if (spf) out.spf = spf;
  const mailFrom = /\bsmtp\.mailfrom=([^\s;]+)/i.exec(value)?.[1].toLowerCase();
  if (mailFrom) out.spfDomain = mailFrom.slice(mailFrom.lastIndexOf('@') + 1);

  const signatures = [...value.matchAll(/\bdkim=([a-z]+)([^;]*)/gi)].map((m) => ({
    result: m[1].toLowerCase(),
    domain: /\bheader\.d=([^\s;]+)/i.exec(m[2])?.[1].toLowerCase(),
  }));
  if (signatures.length) {
    out.dkim = signatures.some((sig) => sig.result === 'pass') ? 'pass' : signatures[0].result;
    out.dkimPassDomains = signatures.filter((sig) => sig.result === 'pass' && sig.domain).map((sig) => sig.domain as string);
  }

  const dmarc = pick('dmarc');
  if (dmarc) out.dmarc = dmarc;
  const compauth = pick('compauth');
  if (compauth) out.compauth = compauth;
  return out;
}

export function normaliseHomoglyphs(label: string): string {
  return label
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's');
}

function editDistance(a: string, b: string): number {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const next = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = row[j];
      row[j] = next;
    }
  }
  return row[b.length];
}

/** True if the domain is one the brand owns, or is the brand's exact name on another ending. */
function belongsToBrand(domain: string, brand: Brand): boolean {
  return brand.domains.includes(domain) || domain.split('.')[0] === brand.name;
}

/**
 * The brand a domain imitates, or null. A domain imitates a brand when it is
 * not the brand's own and its name, after undoing common character swaps,
 * equals the brand name, is one edit away from it, or carries it as a
 * hyphen-separated word ("paypal-security.com").
 */
export function lookalikeOf(domain: string): string | null {
  const registrable = registrableDomain(domain);
  if (!registrable) return null;
  const label = registrable.split('.')[0];
  const candidates = [label, ...label.split('-')].filter(Boolean);
  for (const brand of BRANDS) {
    if (belongsToBrand(registrable, brand)) continue;
    for (const candidate of candidates) {
      const normalised = normaliseHomoglyphs(candidate);
      if (normalised === brand.name && candidate !== label) {
        // Brand used as one word of a longer hyphenated name.
        if (brand.name.length >= FUZZY_MIN_LENGTH) return brand.name;
        continue;
      }
      if (normalised === brand.name) return brand.name;
      if (
        brand.name.length >= FUZZY_MIN_LENGTH &&
        (editDistance(normalised, brand.name) <= 1 || editDistance(candidate, brand.name) <= 1)
      ) {
        return brand.name;
      }
    }
  }
  return null;
}

/**
 * The brand named by one of these address labels, whole or as a
 * hyphen-separated word ("paypal", "microsoft-login"), or null.
 */
export function brandNamedIn(labels: string[]): string | null {
  for (const label of labels) {
    const words = [label, ...label.split('-')].filter(Boolean).map(normaliseHomoglyphs);
    const brand = BRANDS.find((b) => words.includes(b.name));
    if (brand) return brand.name;
  }
  return null;
}

/** True if the brand with this name owns the domain. */
export function isBrandDomain(domain: string, name: string): boolean {
  const brand = BRANDS.find((b) => b.name === name);
  return !!brand && belongsToBrand(domain, brand);
}

const EMAIL_IN_TEXT = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;

export function checkSender(email: EmailInput): Finding[] {
  const findings: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], reason: string) =>
    findings.push({ id, severity, area: 'sender', reason });

  const fromAddress = email.from.address.trim().toLowerCase();
  const fromDomain = registrableDomain(fromAddress);
  const fromHost = fromAddress.slice(fromAddress.lastIndexOf('@') + 1);

  const auth = email.headers === null ? null : parseAuthResults(email.headers);
  if (auth === null) {
    add('auth-unknown', 'info', "The sender's identity could not be verified because this email carries no authentication results.");
  } else {
    const dmarcPassed = auth.dmarc === 'pass';
    if (auth.dmarc === 'fail') {
      add('auth-dmarc-fail', 'high', `This email failed the sender's own anti-forgery check (DMARC), so it may not really be from ${fromDomain ?? 'the address shown'}.`);
    }
    if (!dmarcPassed && (auth.spf === 'fail' || auth.spf === 'softfail')) {
      add('auth-spf-fail', 'suspicious', 'It was sent from a server the sender domain does not authorise (SPF failed).');
    }
    if (!dmarcPassed && auth.dkim === 'fail') {
      add('auth-dkim-fail', 'suspicious', "Its digital signature did not match (DKIM failed), so it may have been altered or forged.");
    }

    // A check can pass for the wrong domain: an attacker's own server passes
    // SPF and DKIM for the attacker's domain while the From line shows someone
    // else. What matters is a pass for the domain the reader actually sees.
    const dmarcTrusted = dmarcPassed || auth.dmarc === 'bestguesspass';
    const alreadyFailed = findings.some((f) => f.id.startsWith('auth-'));
    if (fromDomain && !dmarcTrusted && !alreadyFailed) {
      const spfAligned = auth.spf === 'pass' && !!auth.spfDomain && registrableDomain(auth.spfDomain) === fromDomain;
      const dkimAligned = auth.dkimPassDomains.some((d) => registrableDomain(d) === fromDomain);
      if ((!spfAligned && !dkimAligned) || auth.compauth === 'fail') {
        const others = [...new Set([auth.spf === 'pass' ? auth.spfDomain : undefined, ...auth.dkimPassDomains].filter(Boolean))];
        add(
          'auth-unaligned',
          'suspicious',
          others.length
            ? `Nothing confirms this email really came from ${fromDomain}. The checks that passed were for ${others.join(' and ')}.`
            : `Nothing confirms this email really came from ${fromDomain}: none of the sender checks passed.`,
        );
      } else if (auth.dmarc === 'none') {
        add('auth-no-dmarc', 'info', `${fromDomain} has not set up protection against forgery (no DMARC policy), though this email did pass a check for it.`);
      }
    }
  }

  if (fromDomain) {
    for (const replyTo of email.replyTo) {
      const replyDomain = registrableDomain(replyTo);
      if (replyDomain && replyDomain !== fromDomain) {
        add('replyto-mismatch', 'suspicious', `Replies would go to ${replyDomain}, not to the sender's domain ${fromDomain}.`);
        break;
      }
    }

    const returnPath = email.headers ? getHeader(email.headers, 'Return-Path') : null;
    const returnDomain = returnPath ? registrableDomain(returnPath.replace(/[<>]/g, '')) : null;
    if (returnDomain && returnDomain !== fromDomain) {
      add('returnpath-mismatch', 'info', `It was delivered through ${returnDomain}, which is common for newsletters and mailing services.`);
    }

    const brand = lookalikeOf(fromDomain);
    if (brand) {
      add('lookalike-domain', 'high', `The sender's domain ${fromDomain} imitates ${brand}.`);
    }
  }

  if (hasPunycode(fromHost)) {
    add('punycode-domain', 'suspicious', `The sender's domain ${fromHost} uses special characters that can make it look like a different name.`);
  }

  const shownAddress = EMAIL_IN_TEXT.exec(email.from.name)?.[0].toLowerCase();
  if (shownAddress && shownAddress !== fromAddress) {
    add('displayname-address', 'suspicious', `The sender name shows ${shownAddress}, but the email actually came from ${fromAddress}.`);
  }

  if (fromDomain) {
    const nameWords = email.from.name.toLowerCase().split(/[^a-z0-9]+/);
    const claimed = BRANDS.find((b) => nameWords.includes(b.name) && !belongsToBrand(fromDomain, b));
    if (claimed) {
      add('displayname-brand', 'suspicious', `The sender name mentions ${claimed.name}, but the email came from ${fromDomain}.`);
    }
  }

  return findings;
}
