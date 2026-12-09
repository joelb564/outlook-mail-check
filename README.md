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
  addresses, shorteners, lookalike destinations. Microsoft Safe Links
  wrappers are seen through.
- **Where the links go:** every link's real destination is listed as plain
  text, grouped by site, so you never need to hover over a link in the email.
- **Attachments:** real file type versus the name, anything that can run a
  program or script, disguised names, Office macros, command fields and
  remote templates, PDF scripts and links (including ones hidden in
  compressed parts), web-page files with code, and what is inside zip
  archives. Files it cannot look inside are listed as not checked.
- **QR codes:** read without being scanned, and checked like any other link.
  Found in pictures in the email, inside Word, Excel and PowerPoint files and
  inside PDFs; several codes in one picture; a code cut into pieces across
  neighbouring pictures; and a code drawn out of table cells or block
  characters instead of a picture.
- **Attached emails and invitations:** their links and attachments are
  checked too.
- **Wording:** instructions to run a command yourself.

## What it cannot do

- Recognise known malware by signature, or see what a file does when run.
- Read text inside images.
- Read QR codes in pictures the email loads from the internet (it never fetches
  anything; it tells you how many pictures it could not scan), QR codes drawn
  as shapes inside a PDF rather than stored as a picture, or codes too blurry
  or stylised to decode. A QR code it cannot read looks the same as no QR code.
- Look inside RAR, 7-Zip or password-protected archives (it flags them).
- Look inside saved Outlook messages (.msg).
- Tell whether a real, working website is a fake sign-in page.
- Catch an email with no link or attachment that asks you to phone a number
  or reply with information.

The verdict is **High risk**, **Suspicious** or **No problems found**. It
never says an email is safe: no tool can prove that.

## The Windows helper (optional)

A small program for Windows 11 that the panel can hand attachments to. It adds
what a web page cannot do:

- **Microsoft Defender scan** of each attachment.
- **VirusTotal lookups** with your own free key. Only a file's fingerprint
  (SHA-256) or a site name is sent: never a file, never a full link.
- **Open safely**: opens an attachment in Windows Sandbox (Windows 11 Pro), a
  throwaway copy of Windows with no internet, no clipboard and no access to
  your files. Closing the sandbox destroys everything in it.

Setup:

1. Download `MailCheckHelper.exe` from
   [Releases](https://github.com/joelb564/outlook-mail-check/releases/latest),
   keep it somewhere permanent and run it. It is not signed, so Windows shows
   "Windows protected your PC": choose More info, then Run anyway.
2. A shield icon appears next to the clock. Right-click it to turn on Windows
   Sandbox (needs administrator permission and one restart) or to set a
   VirusTotal key.
3. In Outlook, check an email and choose **Scan with the Windows helper**. A
   window opens. The first time, allow the window and allow it to reach apps on
   this device.

How it is kept safe:

- It listens on this PC only (`127.0.0.1`) and answers only the add-in's own
  website. No other site can use it.
- Attachments it receives are stored as `<fingerprint>.quarantine`, a name
  nothing will open, and deleted within the hour and whenever it starts.
- A file gets its real name back only inside the sandbox. Programs, scripts
  and Office documents are never started, even there: the sandbox shows the
  file in its folder. PDFs, pictures, text and web pages open in the sandbox's
  browser.
- The VirusTotal key is encrypted for your Windows account and can only be set
  from the helper's own menu.

Limits: Office documents cannot be viewed in the sandbox yet (it has no Office).
Attachments inside attached emails or archives are not passed to the helper.
The sandbox is strong isolation, not a guarantee, and malware can behave
differently when it detects one.

## Privacy

Everything runs on your own device, inside Outlook.

- The email and its attachments are never sent anywhere.
- Attachments are inspected as raw data. Nothing is opened, displayed or run.
  Pictures are decoded off-screen to look for QR codes and are never shown.
- Links are read as text. None is ever visited.
- The published site only serves the panel's code. The one outside script is
  Microsoft's own Office.js, which Outlook requires.
- "View on VirusTotal" links open VirusTotal's public page for a file
  fingerprint or domain only when you click them.

## Install

1. Open the published site (`https://<owner>.github.io/<repo>/`) and press
   **Download manifest.xml**.
2. Go to <https://aka.ms/olksideload>. Outlook on the web opens with the
   add-ins dialog.
3. Choose **My add-ins**, then under **Custom Addins** choose
   **Add from File** and pick `manifest.xml`.
4. Open an email. **Check email** appears in the message's app menu. In
   Outlook on Windows it can take up to 24 hours to show.

If "Add from File" is missing, your Microsoft 365 administrator has turned
off custom add-ins and needs to allow it.

## Develop

The helper is in `helper/` (C#, .NET 10): `dotnet test helper/tests/MailCheckHelper.Tests`
and `dotnet publish helper/src/MailCheckHelper -c Release -o out`. Pushing a
`helper-v*` tag builds it on Windows and publishes a release.


    npm install
    npm test
    ADDIN_BASE_URL=https://<owner>.github.io/<repo> npm run build

Pushing to `main` runs the tests and publishes `dist/` to GitHub Pages
(repository Settings, Pages, Source: GitHub Actions).

Design and plan: `docs/superpowers/`.
