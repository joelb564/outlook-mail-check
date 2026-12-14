# Mail Check

A "Check email" button for Outlook. It looks at the open email and its
attachments for signs of phishing or malware and shows a verdict with
reasons, before you open anything.

Works in new Outlook for Windows, Outlook on the web and Outlook on Mac,
with a Microsoft 365 mailbox.

## What it checks

- **Sender:** failed authentication (SPF, DKIM, DMARC), reply-to on another
  domain, lookalike and disguised domains, names that impersonate a brand.
- **Links:** text that shows one site but goes to another, numeric
  addresses, shorteners, lookalike destinations, brand names on free hosting
  or in front of someone else's site, free hosting and tunnel services,
  links that download a program, script, disc image or archive, and site
  names ending in `.zip` or `.mov`. Microsoft Safe Links wrappers, tracking
  links and redirects through Google and Bing are seen through. Links to
  file-sharing and form services are noted, because what is stored there
  cannot be checked: the panel never downloads anything, so a file sent as
  a sharing link instead of an attachment is not looked at, and is listed
  under Not checked. The same kind
  of link inside an attached document is marked Suspicious.
- **Where the links go:** every link's real destination is listed as plain
  text, grouped by site, so you never need to hover over a link in the email.
- **Attachments:** real file type versus the name, anything that can run a
  program or script, disguised names, Office macros (including old-style
  Excel 4.0 macro sheets, in current and older workbooks), command fields and
  remote templates, PDF scripts and links (including ones hidden in
  compressed parts), links inside Word, Excel, PowerPoint and rich-text
  files (current and older formats), web-page files with code, certificates, and what a
  shortcut file would run. Links written in plain text files are checked
  too. Files inside zip archives are opened in memory
  and checked the same way, including a zip inside a zip. A locked file sent
  with its password in the email is High risk. Files it cannot look inside
  are listed as not checked.
- **QR codes:** read without being scanned, and checked like any other link.
  Found in pictures in the email (PNG, JPEG, GIF, BMP, WebP and most TIFF),
  in pictures inside Word, Excel, PowerPoint and rich-text files (current and
  older formats) and inside PDFs; several codes in one picture; a code cut
  into pieces across neighbouring pictures; a code drawn out of table cells
  or block characters; and a code drawn out of filled shapes in an SVG file
  or on a PDF page instead of being stored as a picture.
- **Attached emails and invitations:** their links and attachments are
  checked too, including calendar files attached as ordinary files.
- **Wording:** instructions to run a command yourself.

## What it cannot do

- Recognise known malware by signature, or see what a file does when run.
- Read text inside images.
- Read QR codes in pictures the email loads from the internet (it never fetches
  anything, and says nothing about them), codes in fax-compressed TIFF or
  Windows metafile (EMF/WMF) pictures, codes drawn with lines or curves
  rather than filled shapes, or codes too blurry or stylised to decode. In
  older Office files (.doc, .xls, .ppt) a picture stored in scattered pieces
  is missed. A QR code it cannot read looks the same as no QR code.
- Look inside RAR, 7-Zip or password-protected archives (it flags them).
- Look inside saved Outlook messages (.msg).
- Tell whether a real, working website is a fake sign-in page.
- Catch an email with no link or attachment that asks you to phone a number
  or reply with information.

The verdict is **High risk**, **Suspicious** or **No problems found**. It
never says an email is safe: no tool can prove that.

## How each kind of attachment is treated

A file Mail Check could not examine never counts as "no problems found". It
is either flagged, or named in a **Not checked** section of the report with
the reason, and the top of the report shows how many files were not checked.

**Flagged, because it cannot be opened**

- RAR, 7-Zip, gzip, tar and similar archives: Suspicious.
- Password-protected zips and Office files: Suspicious, or High risk when
  the email also gives the password.
- Programs, scripts, installers, shortcuts, disc images and OneNote
  notebooks: High risk on the file type alone.

**Listed under "Not checked"**

- Saved Outlook messages (`.msg`).
- Any file type Mail Check has no checks for, such as a drawing, a font or
  an e-book.
- Attachments over 25 MB, and attachments that are links to cloud storage.
- Inside a zip: more than 40 files, zips nested more than three deep, or a
  file too large to unpack.
- Pictures beyond the first 40, or when scanning runs out of time.
- Anything that fails part-way through a check.

**Accepted with light checking, and nothing said**

- Plain text (`.txt`, `.csv`, `.json`, source code, settings files): links
  written in them are checked and listed; nothing else is.
- Audio and video: confirmed not to be a disguised program, shortcut or
  disc image, and otherwise accepted by name.
- Pictures: scanned for QR codes only.
- Office, PDF and rich-text files: checked for macros, scripts, links,
  embedded files and QR codes. A file built to exploit a flaw in Word, Excel
  or a PDF reader, with none of those in it, is not detected.

Every report ends with "This check cannot prove an email is harmless" for
that reason.

## Privacy

Everything runs on your own device, inside Outlook.

- The email and its attachments are never sent anywhere.
- Attachments are inspected as raw data. Nothing is opened, displayed or run.
  Pictures are decoded off-screen to look for QR codes and are never shown.
  Drawings (SVG files, PDF pages) are read as lists of shapes and painted
  onto a blank grid in memory; they are never displayed either.
- Links are read as text. None is ever visited.
- The published site only serves the panel's code. The one outside script is
  Microsoft's own Office.js, which Outlook requires.
- The panel page carries a security policy that makes the browser itself
  refuse any connection from it, to anywhere.
- "View on VirusTotal" links open VirusTotal's public page for a file
  fingerprint or domain only when you click them.

## Install

1. Open <https://joelb564.github.io/outlook-mail-check/> and press
   **Download manifest.xml**.
2. Go to <https://aka.ms/olksideload>. Outlook on the web opens with the
   add-ins window.
3. Choose **My add-ins**, scroll to **Custom Addins**, then choose
   **Add a custom add-in**, **Add from File**, and pick `manifest.xml`.
4. Open an email. **Check email** appears in the message's apps menu. In
   Outlook on Windows it can take up to 24 hours to show.

If "Add from File" is missing, your Microsoft 365 administrator has turned
off custom add-ins and needs to allow it.

## Develop


    npm install
    npm test
    ADDIN_BASE_URL=https://<owner>.github.io/<repo> npm run build

Pushing to `main` runs the tests and publishes `dist/` to GitHub Pages
(repository Settings, Pages, Source: GitHub Actions).

`node scripts/make-test-kit.mjs` writes a folder of harmless files that each
trip one check, for trying the add-in on real email.

A Windows helper (Microsoft Defender scan, and opening attachments in Windows
Sandbox) is being kept for a later version on the `sandbox-helper` branch. It
is not part of this version.

## Licence

MIT. See `LICENSE`.

