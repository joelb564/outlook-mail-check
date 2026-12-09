# Panel With Checks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A "Check email" button in Outlook (new Outlook on Windows, web, Mac) that opens a panel, analyses the open email and its attachments on-device, and shows a verdict with reasons.

**Architecture:** A static TypeScript web add-in. Pure check functions take plain data (`EmailInput`) and return `Finding`s; one thin adapter reads the email from Office.js; one renderer draws the report. Built to static files and published on GitHub Pages; an XML manifest points Outlook at them.

**Tech Stack:** Node 22, TypeScript, Vite, Vitest (+ happy-dom), `fflate` (zip listing), `tldts` (registrable domains), Office.js (Mailbox 1.8, headers need 1.9), GitHub Pages via GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-09-outlook-mail-check-design.md`

**Scope:** Build-order step 1 of the spec only. The Windows helper, Defender scan, sandbox, installer, automatic VirusTotal lookups and YARA are a later plan.

## Global Constraints

- The best verdict is the exact text **"No problems found"**. The words "Safe" and "Clean" never appear in the UI.
- Verdict texts are exactly: **"High risk"**, **"Suspicious"**, **"No problems found"**.
- Nothing from the email leaves the device. The only network requests the panel makes are for its own files and Office.js. (Exception: the manual VirusTotal test in Task 9, which sends only the domain `example.com`.)
- The panel never opens, renders or executes anything from the email: attachment bytes are inspected as data; the body is parsed with `DOMParser` into a detached document and never inserted into the page; no link is ever fetched.
- Every string that originates from the email (file names, domains, addresses) reaches the page through `textContent` only. `innerHTML` is not used anywhere in `src/`.
- All libraries are bundled. The only external script is Microsoft's Office.js from `https://appsforoffice.microsoft.com/lib/1/hosted/office.js`, which Outlook requires.
- Limits: attachments over **25 MB** are not analysed; archives are listed **one level deep**, at most **500 entries**; any single archive member is decompressed only if its stated size is at most **10 MB**. Anything skipped is reported under "Not checked", never silently dropped.
- Add-in permission is `ReadItem`. Minimum requirement set is Mailbox 1.8.
- Commit after each task (local commits in the new repository).

## Review Focus

1. **Microsoft Safe Links rewriting.** M365 often rewrites every link to `*.safelinks.protection.outlook.com/?url=<real>`. Expected: checks run against the real destination, and the rewrite itself is never flagged. (Task 3)
2. **Internal or unauthenticated-header mail.** Mail inside the same organisation often has no `Authentication-Results` header. Expected: an informational "could not verify" note, not a Suspicious verdict. (Task 2)
3. **Hostile strings in the report.** A file named `<img src=x onerror=alert(1)>.pdf` or an HTML body with `<script>`. Expected: shown as literal text, nothing executes, no network request. (Tasks 3, 8)
4. **Attachment that Outlook will not hand over** (inline image, drag-dropped message, retrieval error). Expected: listed under "Not checked" with the reason; the rest of the report still appears. (Tasks 7, 8)
5. **Corrupt or truncated container** (broken `.docx`/`.zip`, PDF cut short). Expected: a Suspicious finding "could not be read", no exception, other attachments still checked. (Tasks 5, 6)

---

## File Structure

```
outlook-mail-check/
  package.json, tsconfig.json, vite.config.ts, .gitignore
  manifest.template.xml          Outlook manifest with {{BASE_URL}} placeholders
  scripts/build-manifest.mjs     writes dist/manifest.xml from the template
  .github/workflows/pages.yml    builds and deploys dist/ to GitHub Pages
  public/icon-16.png, icon-32.png, icon-80.png
  taskpane.html                  panel page (Vite entry)
  src/
    types.ts                     shared types
    verdict.ts                   findings -> verdict
    domains.ts                   registrable-domain helpers, Safe Links unwrapping
    checks/sender.ts             auth results, reply-to, display name, lookalikes
    checks/brands.ts             brand list for lookalike checks
    checks/links.ts              link extraction and link checks
    checks/filetype.ts           magic bytes, extensions, dangerous types
    checks/office.ts             OOXML and legacy Office active content
    checks/pdf.ts                PDF active content
    checks/archive.ts            zip listing and contents
    analyze.ts                   runs all checks, hashes, builds the Report
    outlook.ts                   Office.js -> EmailInput
    render.ts                    Report -> DOM
    vtprobe.ts                   manual direct-VirusTotal test
    main.ts                      wires Office.onReady -> read -> analyze -> render
  tests/                         one test file per src file, same name + .test.ts
```

---

### Task 1: Project scaffold, shared types, verdict

**Files:**
- Create: `package.json`, `tsconfig.json`, `vite.config.ts`, `.gitignore`, `src/types.ts`, `src/verdict.ts`
- Test: `tests/verdict.test.ts`

**Interfaces:**
- Produces (in `src/types.ts`):

```ts
export type Severity = 'high' | 'suspicious' | 'info';
export type Area = 'sender' | 'links' | 'attachment';
export interface Finding { id: string; severity: Severity; area: Area; subject?: string; reason: string; }
export interface AttachmentInput {
  name: string; size: number; isInline: boolean;
  kind: 'file' | 'cloud' | 'item';
  bytes?: Uint8Array;   // present for kind 'file' when retrieval worked
  url?: string;         // present for kind 'cloud'
  error?: string;       // why bytes are missing
}
export interface EmailInput {
  from: { name: string; address: string };
  replyTo: string[];          // addresses
  subject: string;
  headers: string | null;     // raw internet headers, null if unavailable
  bodyHtml: string;
  attachments: AttachmentInput[];
}
export type Verdict = 'high-risk' | 'suspicious' | 'no-problems';
export interface NotChecked { subject: string; reason: string; }
export interface Report {
  verdict: Verdict; findings: Finding[]; notChecked: NotChecked[];
  hashes: { name: string; sha256: string }[];
  domains: string[];          // distinct registrable link domains
}
```
- Produces (in `src/verdict.ts`): `verdict(findings: Finding[]): Verdict` and `VERDICT_TEXT: Record<Verdict, string>`.

- [ ] **Step 1:** `git init` in `outlook-mail-check/`. Create `package.json` (`"type": "module"`; scripts `dev: vite`, `build: tsc --noEmit && vite build && node scripts/build-manifest.mjs`, `test: vitest run`), install dev deps `typescript vite vitest happy-dom @types/office-js` and deps `fflate tldts`. `tsconfig.json`: strict, target ES2020, `moduleResolution: bundler`. `vite.config.ts`: `base: './'`, input `taskpane.html`, test `environment: 'happy-dom'`. `.gitignore`: `node_modules`, `dist`.
- [ ] **Step 2: Write the failing test** `tests/verdict.test.ts`:
  - `verdict([])` is `'no-problems'`
  - only `info` findings → `'no-problems'`
  - one `suspicious` + several `info` → `'suspicious'`
  - one `high` among `suspicious` → `'high-risk'`
  - `VERDICT_TEXT` equals `{ 'high-risk': 'High risk', 'suspicious': 'Suspicious', 'no-problems': 'No problems found' }`
- [ ] **Step 3:** Run `npm test`. Expected: FAIL, module not found.
- [ ] **Step 4:** Implement `src/types.ts` and `src/verdict.ts`.
- [ ] **Step 5:** Run `npm test`. Expected: PASS.
- [ ] **Step 6:** Commit: `chore: scaffold project, shared types and verdict`.

---

### Task 2: Sender checks

**Files:**
- Create: `src/domains.ts`, `src/checks/brands.ts`, `src/checks/sender.ts`
- Test: `tests/domains.test.ts`, `tests/sender.test.ts`

**Interfaces:**
- Produces: `registrableDomain(hostOrAddress: string): string | null` (uses `tldts`; accepts `a@b.co.uk` or `x.b.co.uk`, returns `b.co.uk`).
- Produces: `parseAuthResults(headers: string): { spf?: string; dkim?: string; dmarc?: string } | null` (reads the first `Authentication-Results` header, unfolding continuation lines; `null` if absent).
- Produces: `BRANDS: { name: string; domains: string[] }[]` with at least: microsoft (`microsoft.com`, `office.com`, `outlook.com`, `live.com`, `sharepoint.com`), paypal, amazon, apple, google, docusign, dropbox, linkedin, netflix, dhl, fedex, royalmail, hmrc (`gov.uk`).
- Produces: `lookalikeOf(domain: string): string | null` returns the brand name when `domain` is not one of that brand's domains but its first label, after homoglyph normalisation (`0→o`, `1→l`, `3→e`, `5→s`, `rn→m`, `vv→w`), equals a brand name or is within edit distance 1 of a brand name of 5+ letters.
- Produces: `checkSender(email: EmailInput): Finding[]`.

Findings and severities:

| id | condition | severity |
|---|---|---|
| `auth-dmarc-fail` | dmarc is `fail` | high |
| `auth-spf-fail` | spf is `fail` or `softfail`, dmarc not `pass` | suspicious |
| `auth-dkim-fail` | dkim is `fail`, dmarc not `pass` | suspicious |
| `auth-unknown` | `headers` is null or has no `Authentication-Results` | info |
| `replyto-mismatch` | a reply-to registrable domain differs from the From domain | suspicious |
| `returnpath-mismatch` | `Return-Path` domain differs from the From domain | info |
| `displayname-address` | display name contains an email address different from the From address | suspicious |
| `displayname-brand` | display name contains a brand name and the From domain is not one of that brand's domains | suspicious |
| `lookalike-domain` | `lookalikeOf(fromDomain)` is non-null | high |
| `punycode-domain` | From domain has a label starting `xn--` | suspicious |

- [ ] **Step 1: Write failing tests.** `tests/domains.test.ts`: `registrableDomain('a@mail.example.co.uk')` is `'example.co.uk'`; `registrableDomain('not a host')` is `null`. `tests/sender.test.ts`, one test per table row using a `makeEmail(overrides)` helper, plus:
  - headers `Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass` → no `auth-*` finding
  - folded header (value split over two lines with leading whitespace) still parses `dmarc=fail`
  - `headers: null` → exactly one `auth-unknown` with severity `info`, and `verdict()` of the result is `'no-problems'` (Review Focus 2)
  - From `security@paypa1.com` → `lookalike-domain` whose reason contains `paypal`
  - From `noreply@paypal.com` → no `lookalike-domain`, no `displayname-brand` even with name "PayPal"
  - From `x@rnicrosoft.com` → `lookalike-domain`
- [ ] **Step 2:** Run `npx vitest run tests/domains.test.ts tests/sender.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/domains.ts` (`registrableDomain`), `src/checks/brands.ts`, `src/checks/sender.ts`. Reasons are one plain sentence, e.g. `"The sender's domain paypa1.com imitates paypal."`
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: sender checks`.

---

### Task 3: Link checks

**Files:**
- Modify: `src/domains.ts`
- Create: `src/checks/links.ts`
- Test: `tests/links.test.ts`

**Interfaces:**
- Consumes: `registrableDomain`, `lookalikeOf`.
- Produces (in `src/domains.ts`): `unwrapSafeLink(url: string): string`. If the host ends with `safelinks.protection.outlook.com`, returns the decoded `url` query parameter; otherwise returns the input.
- Produces: `extractLinks(bodyHtml: string): { href: string; text: string }[]` using `new DOMParser().parseFromString(bodyHtml, 'text/html')` and reading `a[href]`; only `http:`/`https:` hrefs are returned, each already passed through `unwrapSafeLink`.
- Produces: `checkLinks(email: EmailInput): { findings: Finding[]; domains: string[] }` where `domains` is the distinct registrable domains of all links.

| id | condition | severity |
|---|---|---|
| `link-text-mismatch` | visible text itself looks like a URL or domain (real domain endings only), and its registrable domain differs from the destination's | suspicious (changed during build: newsletters do this legitimately) |
| `link-userinfo` | URL has a username part (`https://paypal.com@evil.example/`) | high |
| `link-lookalike` | `lookalikeOf(destination domain)` is non-null | high |
| `link-ip` | host is an IPv4 or IPv6 literal | suspicious |
| `link-punycode` | host has a label starting `xn--` | suspicious |
| `link-shortener` | registrable domain is in `bit.ly, tinyurl.com, t.co, goo.gl, ow.ly, is.gd, rebrand.ly, cutt.ly` | suspicious |

Each finding's `subject` is the destination host. Identical findings for the same host are reported once.

- [ ] **Step 1: Write failing tests** in `tests/links.test.ts`: one per table row, plus:
  - text "Click here" with any href → no `link-text-mismatch`
  - text `www.mybank.com` href `https://mybank.com/login` → no mismatch
  - Safe Links: href `https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2F192.0.2.7%2Fx&data=abc` → `link-ip` with subject `192.0.2.7`, no finding mentioning `safelinks`, and `domains` does not contain `outlook.com` (Review Focus 1)
  - `mailto:` and `javascript:` hrefs are ignored
  - body `<script>window.__ran = true</script><img src="https://tracker.invalid/p.gif" onerror="window.__ran = true">` → after `extractLinks`, `window.__ran` is `undefined` (Review Focus 3)
  - the same host linked five times → one finding
- [ ] **Step 2:** Run `npx vitest run tests/links.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement `unwrapSafeLink` and `src/checks/links.ts`.
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: link checks`.

---

### Task 4: File type and dangerous types

**Files:**
- Create: `src/checks/filetype.ts`
- Test: `tests/filetype.test.ts`

**Interfaces:**
- Produces: `type Sniffed = 'exe' | 'zip' | 'ole' | 'pdf' | 'rtf' | 'png' | 'jpeg' | 'gif' | 'iso' | 'lnk' | 'html' | 'unknown'`
- Produces: `sniffType(bytes: Uint8Array): Sniffed`. Magic bytes: `MZ` exe; `PK\x03\x04` zip; `D0 CF 11 E0 A1 B1 1A E1` ole; `%PDF` within the first 1024 bytes pdf; `{\rtf` rtf; PNG, JPEG, GIF signatures; `CD001` at offset 0x8001 iso; `4C 00 00 00 01 14 02 00` lnk; `<html`, `<!doctype html` or `<script` (case-insensitive, after leading whitespace/BOM) html.
- Produces: `extensionOf(name: string): string` (lowercase, no dot, `''` if none).
- Produces: `DANGEROUS_EXT: Set<string>` = `exe scr com pif bat cmd ps1 js jse vbs vbe wsf wsh hta lnk iso img vhd vhdx msi jar one chm cpl dll reg`.
- Produces: `checkFileType(att: AttachmentInput): Finding[]` (requires `att.bytes`).

| id | condition | severity |
|---|---|---|
| `type-dangerous` | extension in `DANGEROUS_EXT` | high |
| `type-html` | extension `html`, `htm`, `shtml` or `svg` | suspicious |
| `type-double-ext` | name has two or more extensions and the last is in `DANGEROUS_EXT` or is `html`/`htm` (e.g. `invoice.pdf.exe`) | high |
| `type-disguised-exe` | sniffed `exe` or `lnk` and extension not in `DANGEROUS_EXT` | high |
| `type-mismatch` | sniffed type contradicts the extension's expected type (e.g. `.pdf` that sniffs as `zip`, `.jpg` that sniffs as `html`) | suspicious |
| `type-rtf` | sniffed `rtf` with a `.doc`/`.docx` extension | suspicious |

Expected types: `pdf→pdf`; `docx xlsx pptx docm xlsm pptm→zip`; `doc xls ppt msg→ole`; `png→png`; `jpg jpeg→jpeg`; `gif→gif`; `zip→zip`. Extensions not in this map never produce `type-mismatch`. Skip all checks when `att.isInline` and the sniffed type is `png`, `jpeg` or `gif`.

- [ ] **Step 1: Write failing tests**: one per table row, building bytes inline (e.g. `new Uint8Array([0x4d, 0x5a, ...])`), plus: `report.pdf` with real `%PDF-1.7` bytes → no findings; inline `image001.png` with PNG bytes → no findings; `photo.jpg` containing `MZ` → `type-disguised-exe`; empty bytes → `sniffType` is `'unknown'` and no exception.
- [ ] **Step 2:** Run `npx vitest run tests/filetype.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/checks/filetype.ts`.
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: file type checks`.

---

### Task 5: Office and PDF active content

**Files:**
- Create: `src/checks/office.ts`, `src/checks/pdf.ts`
- Test: `tests/office.test.ts`, `tests/pdf.test.ts`

**Interfaces:**
- Consumes: `sniffType`.
- Produces: `checkOffice(att: AttachmentInput): Finding[]` (call when sniffed `zip` with an Office extension, or sniffed `ole`).
- Produces: `checkPdf(att: AttachmentInput): Finding[]` (call when sniffed `pdf`).
- Produces (in `office.ts`, reused by Task 6): `listZip(bytes: Uint8Array): { entries: { name: string; size: number }[]; encrypted: boolean } | null`. Uses `fflate.unzipSync` with a `filter` that records each entry and returns `false`, so nothing is decompressed. `encrypted` is bit 0 of the general-purpose flag at offset 6 of the first local file header. Returns `null` if fflate throws.
- Produces: `readZipEntry(bytes: Uint8Array, name: string): Uint8Array | null`, decompressing one entry only if its stated size is at most 10 MB.

OOXML (zip) findings:

| id | condition | severity |
|---|---|---|
| `office-macro-autorun` | an entry ending `vbaProject.bin` whose bytes contain any of `AutoOpen`, `Auto_Open`, `Document_Open`, `Workbook_Open`, `AutoExec` (ASCII, case-insensitive) | high |
| `office-macro` | an entry ending `vbaProject.bin`, no auto-run marker | suspicious |
| `office-external-template` | any `*.rels` entry containing `TargetMode="External"` together with `attachedTemplate` or `oleObject` or `frame` | high |
| `office-ole-object` | an entry under `embeddings/` | suspicious |
| `office-unreadable` | `listZip` returns `null` | suspicious |

Legacy (ole) findings, by byte search over the whole file:

| id | condition | severity |
|---|---|---|
| `office-encrypted` | contains UTF-16LE `EncryptedPackage` | suspicious |
| `office-macro` | contains UTF-16LE `_VBA_PROJECT` or `Macros` | suspicious |
| `office-macro-autorun` | macro present and an auto-run marker (ASCII list above) is present | high |

PDF findings, by byte search for name tokens (match `/Name` followed by a non-letter):

| id | token | severity |
|---|---|---|
| `pdf-launch` | `/Launch` | high |
| `pdf-javascript` | `/JavaScript` or `/JS` | suspicious |
| `pdf-openaction` | `/OpenAction` or `/AA` | suspicious, only if `pdf-javascript` or `pdf-launch` also present |
| `pdf-embedded-file` | `/EmbeddedFile` | suspicious |
| `pdf-unreadable` | no `%%EOF` in the last 2048 bytes | suspicious |

- [ ] **Step 1: Write failing tests.** Build OOXML fixtures in the test with `fflate.zipSync` (e.g. `{ 'word/document.xml': ..., 'word/vbaProject.bin': strToU8('...Document_Open...') }`). Cover every row in all three tables, plus:
  - a plain docx (only `[Content_Types].xml` and `word/document.xml`) → no findings
  - a docx cut to its first 100 bytes → `office-unreadable`, no exception (Review Focus 5)
  - `listZip` on a 1 KB zip whose entry states a size of 5 GB returns the entry without allocating it, and `readZipEntry` for it returns `null`
  - a minimal PDF (`%PDF-1.4 ... %%EOF`) → no findings
  - a PDF containing `/JSON` but not `/JS ` → no `pdf-javascript`
  - a PDF with no `%%EOF` → `pdf-unreadable` (Review Focus 5)
- [ ] **Step 2:** Run `npx vitest run tests/office.test.ts tests/pdf.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement both files. Use a shared `indexOfBytes(haystack, needle, caseInsensitive)` helper inside `office.ts` and export it for `pdf.ts`.
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: office and pdf active-content checks`.

---

### Task 6: Archive checks

**Files:**
- Create: `src/checks/archive.ts`
- Test: `tests/archive.test.ts`

**Interfaces:**
- Consumes: `listZip`, `extensionOf`, `DANGEROUS_EXT`.
- Produces: `checkArchive(att: AttachmentInput): { findings: Finding[]; notChecked: NotChecked[] }` (call when sniffed `zip` and the extension is not an Office one).

| id | condition | severity |
|---|---|---|
| `archive-encrypted` | `encrypted` is true | suspicious |
| `archive-dangerous` | any entry's extension is in `DANGEROUS_EXT` or the entry has a dangerous double extension | high (one finding per entry, at most 5, then "and N more") |
| `archive-nested` | any entry with extension `zip rar 7z iso img` | suspicious |
| `archive-unreadable` | `listZip` returns `null` | suspicious |

More than 500 entries: check the first 500 and add a `notChecked` item with reason `"Archive has more than 500 files; only the first 500 were checked."` Nested archives are not opened.

- [ ] **Step 1: Write failing tests** with `fflate.zipSync` fixtures: one per row, plus a zip of two `.txt` files → no findings; 501 entries → exactly one `notChecked`; truncated zip → `archive-unreadable`, no exception (Review Focus 5); an entry named `docs/invoice.pdf.exe` → `archive-dangerous` whose `reason` contains the entry name.
- [ ] **Step 2:** Run `npx vitest run tests/archive.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/checks/archive.ts`.
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: archive checks`.

---

### Task 7: Analysis orchestrator

**Files:**
- Create: `src/analyze.ts`
- Test: `tests/analyze.test.ts`

**Interfaces:**
- Consumes: every `check*` function, `sniffType`, `verdict`.
- Produces: `analyze(email: EmailInput): Promise<Report>`.
- Produces: `sha256Hex(bytes: Uint8Array): Promise<string>` using `crypto.subtle.digest`.
- Produces: `MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024`.

Behaviour:
- Runs `checkSender` and `checkLinks` once.
- For each attachment:
  - `kind: 'cloud'` → treat `url` as a link (run the link checks on it); no file checks.
  - `kind: 'item'` → `notChecked`: `"Attached emails and calendar items are not checked."`
  - `error` set or `bytes` missing → `notChecked` with the error text.
  - `size` or `bytes.length` over `MAX_ATTACHMENT_BYTES` → `notChecked`: `"Larger than 25 MB."`
  - otherwise: `checkFileType`, then by sniffed type `checkOffice` / `checkPdf` / `checkArchive`, and add `{ name, sha256 }` to `hashes`.
- Every attachment finding gets `subject` set to the attachment name.
- Each check call is wrapped so an exception becomes a `notChecked` entry `"Check failed: <message>"` for that attachment and analysis continues.
- Findings are sorted high, suspicious, info.

- [ ] **Step 1: Write failing tests**:
  - clean email, no attachments → `verdict` `'no-problems'`, `findings` contains only `info` items or none
  - email with a macro docx and DMARC fail → `'high-risk'`, findings from both areas, sorted with `high` first
  - `sha256Hex(strToU8('abc'))` is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
  - a 26 MB attachment → in `notChecked`, not hashed, no exception
  - attachment with `error: 'Outlook could not provide this attachment.'` → in `notChecked` with that text, and a second, valid attachment in the same email is still checked (Review Focus 4)
  - a cloud attachment whose URL host is an IP → `link-ip`
  - when `checkPdf` is mocked to throw → `notChecked` has `"Check failed: ..."` and the report is still returned
- [ ] **Step 2:** Run `npx vitest run tests/analyze.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/analyze.ts`.
- [ ] **Step 4:** Run `npm test`. Expected: all PASS.
- [ ] **Step 5:** Commit: `feat: analysis orchestrator`.

---

### Task 8: Outlook adapter and panel rendering

**Files:**
- Create: `taskpane.html`, `src/outlook.ts`, `src/render.ts`, `src/main.ts`
- Test: `tests/render.test.ts`, `tests/outlook.test.ts`

**Interfaces:**
- Consumes: `analyze`, `Report`, `VERDICT_TEXT`.
- Produces: `readEmail(item: Office.MessageRead): Promise<EmailInput>`.
- Produces: `renderReport(root: HTMLElement, report: Report): void`, `renderError(root: HTMLElement, message: string): void`, `renderLoading(root: HTMLElement): void`.

`readEmail`:
- `from`, `subject` from the item; `replyTo` is not exposed in read mode, so parse the `Reply-To` header from the internet headers when available, else `[]`.
- `headers`: `item.getAllInternetHeadersAsync` when `Office.context.requirements.isSetSupported('Mailbox', '1.9')`, else `null`.
- `bodyHtml`: `item.body.getAsync(Office.CoercionType.Html)`.
- Attachments: for each `item.attachments` entry call `item.getAttachmentContentAsync(id)`. Format `Base64` → `kind: 'file'` with decoded `bytes`; `Url` → `kind: 'cloud'` with `url`; `Eml` / `ICalendar` → `kind: 'item'`. A failed call → `kind: 'file'` with `error: 'Outlook could not provide this attachment.'` Attachments larger than 25 MB are not fetched; they get `error: 'Larger than 25 MB.'`

`renderReport` layout (all text set with `textContent`):

```
[ High risk ]                      <- .verdict.verdict-high-risk
3 problems found

Sender
  ! The sender's domain paypa1.com imitates paypal.
Links
  ! evil.example: the link text shows a different site...
Attachments
  invoice.docm
    ! Contains a macro that runs automatically when opened.
    View on VirusTotal             <- a[href=https://www.virustotal.com/gui/file/<sha256>]

Not checked
  big.iso: Larger than 25 MB.

Link domains
  evil.example  View on VirusTotal <- a[href=https://www.virustotal.com/gui/domain/<domain>]

This check cannot prove an email is harmless.
```

VirusTotal links have `target="_blank"` and `rel="noopener noreferrer"`. With no findings the summary line reads "No problems found" and the footer sentence is still shown.

`main.ts`: `Office.onReady` → `renderLoading` → `readEmail` → `analyze` → `renderReport`; any exception → `renderError("Could not check this email: <message>")`. Re-run on `Office.EventType.ItemChanged` so a pinned panel follows the selected email.

- [ ] **Step 1: Write failing tests.** `tests/render.test.ts`:
  - a `no-problems` report renders the text `No problems found` and the page text contains neither `Safe` nor `Clean` (case-insensitive word match)
  - a report with a finding whose `subject` is `<img src=x onerror="window.__x=1">.pdf` renders that exact string as text; `root.querySelector('img')` is `null`; `window.__x` is `undefined` (Review Focus 3)
  - each hash produces a link with href `https://www.virustotal.com/gui/file/<sha256>` and `rel` containing `noopener`
  - `notChecked` items appear under a "Not checked" heading; the heading is absent when the list is empty (Review Focus 4)
  - the footer sentence `This check cannot prove an email is harmless.` is always present
  - `grep -R "innerHTML" src/` finds nothing (run as a test with `fs` over `src/`)

  `tests/outlook.test.ts`, with a hand-built fake `item`:
  - Base64 attachment → `kind: 'file'` with correct decoded bytes
  - `Url` format → `kind: 'cloud'`
  - `getAttachmentContentAsync` reporting failure → `error` set, other attachments still returned (Review Focus 4)
  - Mailbox 1.9 unsupported → `headers` is `null`
- [ ] **Step 2:** Run `npx vitest run tests/render.test.ts tests/outlook.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/render.ts`, `src/outlook.ts`, `src/main.ts`, and `taskpane.html` (loads Office.js from the Microsoft URL in Global Constraints, then `src/main.ts`; a single `<main id="app">`; plain CSS in the page, system font, works at 320 px wide; verdict colours red / amber / neutral grey, never green).
- [ ] **Step 4:** Run `npm test` then `npm run build`. Expected: all PASS; `dist/taskpane.html` exists.
- [ ] **Step 5:** Commit: `feat: outlook adapter and report panel`.

---

### Task 9: Manifest, GitHub Pages, and in-Outlook verification

**Files:**
- Create: `manifest.template.xml`, `scripts/build-manifest.mjs`, `.github/workflows/pages.yml`, `public/icon-16.png`, `public/icon-32.png`, `public/icon-80.png`, `src/vtprobe.ts`, `README.md`
- Modify: `src/render.ts`, `taskpane.html`
- Test: `tests/manifest.test.ts`, `tests/vtprobe.test.ts`

**Interfaces:**
- Produces: `probeVirusTotal(apiKey: string): Promise<'worked' | 'blocked' | 'bad-key'>`. Sends `GET https://www.virustotal.com/api/v3/domains/example.com` with header `x-apikey`. A thrown network/CORS error → `'blocked'`; status 401 → `'bad-key'`; status 200 → `'worked'`.
- Produces: `dist/manifest.xml`, built from the template by replacing `{{BASE_URL}}` with the `ADDIN_BASE_URL` environment variable (no trailing slash; the script exits non-zero if it is unset or not `https://`).

Manifest content:
- `OfficeApp` `xsi:type="MailApp"`, a freshly generated GUID as `Id`, `DisplayName` "Mail Check", `Permissions` `ReadItem`, `Requirements` Mailbox `MinVersion="1.8"`, `Hosts` Mailbox.
- `FormSettings` read form and a `Rule` for `ItemType="Message" FormType="Read"`.
- `VersionOverrides` 1.1 with a `MessageReadCommandSurface` button labelled "Check email" whose action is `ShowTaskpane` with `SupportsPinning` true, source `{{BASE_URL}}/taskpane.html`.
- Icons at `{{BASE_URL}}/icon-16.png`, `-32`, `-80`.

Pages workflow: on push to `main`: `npm ci`, `npm test`, `npm run build` with `ADDIN_BASE_URL=https://${{ github.repository_owner }}.github.io/${{ github.event.repository.name }}`, then `actions/upload-pages-artifact` on `dist` and `actions/deploy-pages`.

VirusTotal test UI: a collapsed "Advanced" section at the bottom of the panel with a password-type input and a button "Test direct VirusTotal lookup". The result is shown as one of: "Worked: direct lookups are possible from this Outlook.", "Blocked by the browser: lookups need the Windows helper.", "VirusTotal rejected the key." The key is held in memory only and is not saved.

- [ ] **Step 1: Write failing tests.** `tests/manifest.test.ts`: running the script with `ADDIN_BASE_URL=https://example.github.io/x` produces XML that parses, contains no `{{`, has `<Permissions>ReadItem</Permissions>`, and every URL in it starts with `https://example.github.io/x/`; running it with the variable unset exits non-zero. `tests/vtprobe.test.ts` with `fetch` mocked: rejects with `TypeError` → `'blocked'`; 401 → `'bad-key'`; 200 → `'worked'`; the request URL is exactly the `example.com` domain endpoint.
- [ ] **Step 2:** Run `npx vitest run tests/manifest.test.ts tests/vtprobe.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement the template, script, icons (simple shield glyph), `vtprobe.ts`, the Advanced section, and the workflow. `README.md`: what it is, the install steps below, and the privacy statement from Global Constraints.
- [ ] **Step 4:** Run `npm test` and `ADDIN_BASE_URL=https://example.github.io/x npm run build`. Expected: all PASS; `dist/manifest.xml` exists.
- [ ] **Step 5:** Commit: `feat: manifest, pages deploy, virustotal probe`.
- [ ] **Step 6 (needs the user's go-ahead, it publishes code):** Create a public GitHub repository `outlook-mail-check`, push `main`, set Pages source to "GitHub Actions". Confirm the workflow run succeeds and `https://<owner>.github.io/outlook-mail-check/taskpane.html` and `/manifest.xml` load.
- [ ] **Step 7 (user, in Outlook):** Download `manifest.xml` from the Pages site. Open `https://aka.ms/olksideload` → My add-ins → Custom Addins → Add from File. Then verify, first in Outlook on the web and then in new Outlook on Windows:
  1. "Check email" appears on an open message and the panel opens.
  2. An ordinary email from a known sender shows "No problems found".
  3. An email with a PDF attachment lists the attachment with a working "View on VirusTotal" link.
  4. A known phishing or spam email shows at least one finding.
  5. Advanced → paste the VirusTotal key → "Test direct VirusTotal lookup". Record the result for each Outlook client.
- [ ] **Step 8:** Record the results of Step 7 in `docs/superpowers/plans/2026-12-09-panel-with-checks-results.md`, including the VirusTotal result per client, and update the spec's VirusTotal row if any client reports "Worked".

---

## Not in this plan

- Windows helper, Defender scan, quarantine, "Open safely", installer.
- Automatic VirusTotal lookups and key storage (decided after Task 9 Step 7.5).
- YARA.
- Outlook on Mac test pass (needs a Mac; do when one is available).
