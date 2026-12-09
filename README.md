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

    npm install
    npm test
    ADDIN_BASE_URL=https://<owner>.github.io/<repo> npm run build

Pushing to `main` runs the tests and publishes `dist/` to GitHub Pages
(repository Settings, Pages, Source: GitHub Actions).

Design and plan: `docs/superpowers/`.
