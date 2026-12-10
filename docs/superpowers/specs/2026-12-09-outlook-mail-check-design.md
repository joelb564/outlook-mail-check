# Outlook Mail Check: design

Date: 2026-12-09 (revised same day: checks moved into the panel, panel hosted on GitHub Pages)
Status: awaiting approval

## Intent

A "Check email" button in Outlook that tells the user whether an email and
its attachments look malicious **before** anything is opened. On Windows, an
optional helper app adds the ability to open an attachment in an isolated
Windows Sandbox that cannot reach the rest of the PC or the network.

Why: Outlook's built-in protection is thin for a single user, Microsoft is
removing Application Guard for Office (gone by December 2027), and the user
wants a deliberate "check first, then open safely" step with as little setup
as possible. A hosted analysis server was ruled out as too much setup.

## Target environment (decided by the user)

- Microsoft 365 mailbox.
- The button and checks: new Outlook for Windows, Outlook on the web, and
  Outlook on Mac.
- The sandbox: Windows 11 Pro, 24H2 or later, with the helper installed.
- The panel's files are published on GitHub (GitHub Pages).

## Goals

1. One click in Outlook gives a risk verdict with plain-language reasons in a
   few seconds, on any device where the add-in runs.
2. On a Windows PC with the helper, one more click opens the attachment in
   Windows Sandbox with no network and no access to host files.
3. All analysis happens on the user's device. Nothing about the email leaves
   it unless the user turns on the optional hash lookup.
4. Setup is: publish the files once, add the button once. For the sandbox:
   run one installer and reboot once.

## Non-goals

- Outlook mobile and classic Outlook.
- A sandbox on Mac or in the web version.
- Scanning every incoming email automatically.
- Watching what a file does when it runs and reporting on it (behavioural
  analysis). The sandbox is for safe viewing, not for detection.

## Anti-goals (these would make it a failure even if it works)

- Showing a green "Safe" verdict. The best result is "No problems found".
- Email content or attachments leaving the device without the user opting in.
- A quarantined attachment that can be run on the host by a stray
  double-click.
- A local helper that any website or other program can talk to.
- The published site loading code from anywhere else (no third-party
  scripts or CDNs). The one exception is Microsoft's own Office.js, which
  Outlook add-ins must load from Microsoft's servers.
- The panel opening, rendering or executing anything from the email. It
  inspects attachment bytes as data only, parses the body as inert text
  (never inserted into the page), and never visits a link.
- An archive or oversized attachment freezing Outlook: size and depth limits
  apply, and anything over the limit is reported as "not checked".

## Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| 1 | Web add-in + analysis server | Works everywhere; needs a server kept running | Rejected by the user: too much setup |
| 2a | Web add-in served by a local Windows helper, checks in the helper | No hosting at all; Windows only | Superseded when Mac and web came into scope |
| 2b | Web add-in hosted as static files, checks in the panel, optional Windows helper for the sandbox | Works on Windows, Mac and web; needs a free static site; panel-to-helper link is harder | **Chosen** |
| 3 | Classic COM plugin | Does not run in new Outlook | Ruled out |

## How it works

```
GitHub Pages                Outlook (Windows / Mac / web)
+----------------+  files   +---------------------------+
| panel + checks | -------> | "Check email" panel       |
| (static files) |          | runs the checks on-device |
+----------------+          | shows verdict + reasons   |
                            +-------------+-------------+
                                          | localhost, only if a helper answers
                                          v
                            +---------------------------+  wsb  +------------------+
                            | Helper (Windows tray app) | ----> | Windows Sandbox  |
                            | Defender scan, quarantine |       | no network,      |
                            | "Open safely"             |       | read-only folder |
                            +---------------------------+       +------------------+
```

### The panel (web add-in)

- A task-pane add-in for message read mode, with one ribbon button.
- Hosted as static files on GitHub Pages. The site only serves code; no
  email data is sent to it.
- On open it reads sender, reply-to, subject, full internet headers, body
  HTML, and each attachment's name, size and bytes
  (`getAttachmentContentAsync`, Mailbox 1.8; headers need Mailbox 1.9).
- Runs the checks itself, in the browser engine inside Outlook, and shows
  the verdict.
- Each time it opens it tries to reach the helper on localhost. If one
  answers, it adds the Defender result and the "Open safely" button. If not,
  it runs in checks-only mode and says nothing about the sandbox.
- Lists every link's real destination as plain, non-clickable text, grouped
  by site, so the user can judge links without hovering over them in the
  email (added at the user's request; they value this over brand-name
  matching).
- Cloud attachments (OneDrive/SharePoint links) arrive as URLs, not files.
  They are checked as links.

### The checks

| Area | Check | Where |
|---|---|---|
| Sender | SPF / DKIM / DMARC from `Authentication-Results` | Panel |
| Sender | From vs Reply-To vs Return-Path domains | Panel |
| Sender | Display name impersonating a different address or brand | Panel |
| Sender | Lookalike domain (homoglyphs, punycode, near-miss of known brands) | Panel |
| Links | Visible text vs real destination | Panel |
| Links | Raw IP, URL shortener, punycode host, `@` tricks | Panel |
| Attachment | Real file type (magic bytes) vs extension; double extension | Panel |
| Attachment | Dangerous type (exe, scr, js, vbs, lnk, iso, img, hta, one, html) | Panel |
| Attachment | Office macros, auto-run, external template or OLE objects | Panel |
| Attachment | PDF with JavaScript, launch actions or embedded files | Panel |
| Attachment | Archive contents (one level deep); password-protected archive | Panel |
| Attachment | YARA rules | Panel if it works in the browser, otherwise helper |
| Attachment and link domains (opt-in) | Automatic VirusTotal lookup: SHA-256 hash and domain only, never the file or full URL | Helper only (VirusTotal refuses browser calls; tested 2026-12-09) |
| Attachment and link domains | "View on VirusTotal" link that opens the public results page in the browser; no key needed | Panel |
| Attachment | Microsoft Defender scan | Helper only |

Each finding has a severity and a one-line plain-language reason. The verdict
is the worst severity found: **High risk**, **Suspicious**, or
**No problems found**. The panel lists the reasons under it.

### The helper (Windows only, optional)

- A tray app that starts with Windows and listens on `127.0.0.1` only, over
  HTTPS with its own localhost certificate.
- Accepts requests only from the add-in's GitHub Pages origin, so other
  websites cannot use it.
- Endpoints: `GET /health`, `POST /scan` (Defender, and YARA / VirusTotal if
  they could not run in the panel), `POST /open-safely`.
- Keeps no history. The quarantine folder is emptied when the sandbox closes
  and on helper start.

### Quarantine and "Open safely"

- Attachment bytes are written to a helper-owned folder with the name
  `<hash>.quarantine`, so nothing on the host will run or preview them.
- "Open safely" builds a per-launch folder holding the file under its real
  name, then starts Windows Sandbox with:
  - networking disabled
  - that folder mapped read-only
  - the viewer folder mapped read-only
  - clipboard redirection off
  - a logon command that opens the file with the right viewer
- Uses the `wsb` command where available, with a generated `.wsb` file as the
  fallback.
- Viewers: Edge (already in the sandbox) for PDF, images, HTML and text;
  bundled portable LibreOffice for Office documents. Executables and scripts
  are never auto-run; the sandbox opens to the folder instead.
- If the verdict is High risk, "Open safely" shows an extra warning first.
- Only one sandbox can run at a time.

### Setup

Once, for the add-in:

1. Publish the built panel files to a GitHub Pages site.
2. Add the button: open `aka.ms/olksideload`, My add-ins, Add from File,
   pick the manifest. It follows the mailbox to every device. It can take up
   to 24 hours to appear in Outlook on Windows.

Per Windows PC, for the sandbox:

1. Run the installer: installs the helper, enables Windows Sandbox (one
   reboot), creates and trusts a localhost-only certificate.

## Decisions made by the builder side (not yet confirmed by the user)

- **Panel and checks in TypeScript**, built to plain static files, with all
  libraries bundled in.
- **Helper in C# / .NET 8**, single self-contained executable.
- **Macro and PDF checks detect presence, not intent.**
- **VirusTotal lookup off by default**; needs the user's own free API key
  (confirmed by the user as acceptable), pasted once into the helper's
  settings and stored on that PC, never in the published code.
- **LibreOffice portable is bundled with the helper** (about 300 MB).
- **Installer built with Inno Setup.**
- **The GitHub repository is public.** Free GitHub Pages needs that. The code
  holds no secrets, so this is acceptable; a private repository needs a paid
  plan.

## Known risks

1. **The panel may not be able to reach the helper.** A browser restriction
   called Local Network Access blocks public pages from calling localhost
   unless permitted. In new Outlook on Windows this may work with a one-time
   prompt or may be blocked; in Outlook on the web it is probably blocked.
   Tested by a prototype. Fallback: a second, Windows-only manifest whose
   panel is served by the helper from localhost.
2. **YARA is unproven inside a browser.** If it fails there, it moves to the
   helper and is absent in checks-only mode. (VirusTotal is settled: its API
   sends no cross-origin permission headers, so automatic lookups run in the
   helper only. Free-key limits are 4 lookups a minute and 500 a day, for
   non-commercial use; the helper prioritises attachments, de-duplicates
   domains, skips well-known ones, caches results, and reports the rest as
   "not checked".)
3. **Whoever controls the GitHub account controls code that reads email.**
   The account needs two-factor sign-in, and the site must load nothing from
   third parties.
4. **The Microsoft 365 admin may have disabled custom add-ins.** If "Add from
   File" is missing, an admin has to allow it or deploy the add-in.
5. **Outlook on Mac may behave differently** (it uses Safari's engine). The
   checks need a test pass there.
6. **Sandbox start-up takes 10 to 20 seconds.**
7. **Malware can detect a sandbox and behave**, and Hyper-V escape bugs are
   found and patched from time to time. Windows must be kept updated, and the
   tool never claims a file is safe.

## Build order

1. **Panel with checks**, published on GitHub Pages and added to Outlook.
   Usable on its own on Windows, Mac and web.
2. **Prototype (throwaway):** the panel calling a bare localhost helper from
   new Outlook on Windows. Decides risk 1.
3. Helper: localhost HTTPS, origin check, Defender scan, quarantine.
4. "Open safely": sandbox launch with viewer.
5. Installer.

Code is written on the Linux home lab. Step 1 can be tested in Outlook on
the web from any machine; steps 2 to 5 are tested on the Windows 11 Pro PC.

## Testing

- Unit tests for each check using fixture emails and files.
- Fixtures: the EICAR test file, a harmless macro-enabled document, a PDF
  with JavaScript, a double-extension file, an email with failed DMARC, an
  email with mismatched link text.
- Manual end-to-end in new Outlook on Windows, Outlook on the web and
  Outlook on Mac: clean email, each fixture, cloud attachment.
- With the helper: helper not running, sandbox already open, and a check
  from inside the sandbox that there is no network and the shared folder is
  read-only.

## Left to the builder

- Panel layout and styling.
- Which public YARA rule set to ship and how it is updated.
- The list of brands used for lookalike-domain checks.
- Exact severity assigned to each finding.
- Helper port number and how a port clash is handled.
- Attachment size limit for in-panel analysis.

## Changes made when the helper was built (2026-12-09)

Decisions taken by the builder, replacing what is written above:

- **The panel reaches the helper through a pop-up window, not directly.**
  Browsers now block a framed page (which the panel is) from calling a program
  on the same PC. A top-level window may, after a one-time permission prompt.
  The panel opens `helper.html` with Outlook's dialog API and passes the
  attachments to it in pieces. Not yet confirmed in Outlook.
- **Plain HTTP on 127.0.0.1, no certificate.** The traffic never leaves the
  PC, and this avoids installing a trusted certificate, which is itself a
  risk. Costs: depends on the browser's exemption for loopback addresses.
- **.NET 10, not .NET 8** (8 went out of support in November 2026).
- **No installer.** One self-contained executable that offers to start with
  Windows and can turn on Windows Sandbox from its tray menu.
- **A `.wsb` file only**, not the `wsb` command, since it works on every
  Windows 11 version.
- **The file keeps its `.quarantine` name on the PC even for "Open safely"**
  and is renamed only inside the sandbox, which is stricter than the per-launch
  folder described above.
- **LibreOffice is not bundled.** Office documents are shown in their folder
  inside the sandbox and not opened. To be revisited once the sandbox basics
  are confirmed on a real PC.
- **YARA rules are not included.**
- **VirusTotal thresholds:** three or more scanners is High risk, one or two
  is Suspicious.


## Helper 0.2: document viewer and sandbox log

- **Document viewer.** Word was ruled out for the sandbox: Windows Sandbox starts
  blank every time, installing Office takes minutes per file and wants a
  Microsoft sign-in inside the box. LibreOffice is used instead, purely to view.
  The helper uses an installed copy if there is one, otherwise fetches the
  newest stable MSI from documentfoundation.org on request, accepts it only
  with a valid signature from The Document Foundation, and unpacks it with
  `msiexec /a` (nothing installed into Windows). The folder is mapped read-only
  into the sandbox only when an office document is opened. Documents open with
  `--view`, with `MacroSecurityLevel` 3 and `DisableMacrosExecution` written
  into a fresh LibreOffice profile first.
- **Start script.** The sandbox now starts a fixed PowerShell script
  (`sandbox-start.ps1`, the same for every file) instead of a one-line command.
  Only the fingerprint, the sanitised name and the mode are passed, and the
  script validates all three.
- **Activity log.** The script records new processes (with parent and command
  line), new program or script files under `C:\Users` and `C:\ProgramData`,
  new autostart entries and DNS lookups, and writes them every three seconds
  to one writable mapped folder. This is the only writable share. The helper
  reads only `activity.json`, at most 512 KB, never follows a link, never runs
  anything from the folder, empties it before every launch, and treats every
  string in it as untrusted text.
- **What is reported.** High: a program started by the browser or viewer that
  is not part of it. Suspicious: a program running from a user folder, a new
  program or script file outside the places Windows and the viewers write to,
  a new autostart entry, and site lookups other than Windows' own. The lists
  of ordinary folders and sites are first guesses and have not yet been
  calibrated against a real Windows Sandbox.
- **Not done.** No attempt is made to make a file run (no macros, no starting
  programs). That would need a full virtual machine with Office and was left
  out to keep setup small.
