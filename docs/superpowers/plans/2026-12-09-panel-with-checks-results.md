# Panel With Checks: in-Outlook results

Date: 2026-12-09. Client: Outlook on the web, Outlook.com mailbox.

| Check | Result |
|---|---|
| Manifest accepted via Add from File | Yes |
| "Check email" button appears and panel opens | Yes |
| Ordinary email (retailer order confirmation with PDF) | "No problems found"; PDF listed; link destinations shown |
| Test email: 5 attachments | All 5 arrived; 4 flagged as expected; clean control not flagged |
| Test email: 6 links | First run: only 1 of 5 bad links flagged, because Gmail wrapped every link in `google.com/url?q=`. Fixed (links are resolved through redirect parameters). Second run: all 5 bad links flagged, ordinary link not flagged, each shown "via www.google.com" |
| Direct VirusTotal lookup from the panel | "Blocked by the browser", as predicted. Automatic lookups need the Windows helper |

Not yet tested: new Outlook on Windows, Outlook on Mac, a real phishing
email, a sender that fails SPF/DKIM/DMARC, test files 4 and 6 (fake program,
zip with a script), which Gmail would not carry.

Follow-ups done after this test:

- The VirusTotal test box was removed from the panel (question settled).
- Tracking links are now read through to the final site: Mandrill links,
  addresses base64-encoded in a parameter, and addresses embedded in the path.
  Covered by automated tests; not yet re-checked in Outlook.

Known gap: trackers that use an opaque code with no address inside (for
example SendGrid and Mailchimp campaign links) can only be shown as the
tracking service.
