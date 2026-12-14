/**
 * Lists of services that matter when judging where a link goes. Matching is
 * by name only; nothing is ever fetched.
 */

/** Services that shorten a link and so hide where it goes. Matched on the registrable domain or the whole host. */
export const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rebrand.ly', 'cutt.ly',
  'tiny.cc', 'tiny.one', 'rb.gy', 'shorturl.at', 't.ly', 'buff.ly', 'lnkd.in', 'qrco.de', 'v.gd', 's.id',
  'cutt.us', 'bit.do', 'reurl.cc', 'l.ead.me', 'soo.gd', 'clck.ru', 'u.to', 'x.co', 'ift.tt', 'dlvr.it',
  'trib.al', 'snip.ly', 'shorte.st', 'adf.ly', 'urlz.fr', 'kutt.it', 'zpr.io', 'lihi.cc', 'goo.su', 'did.li',
  'bl.ink', 'me-qr.com', 'qr.link', 'qr-codes.io', 'scnv.io', 'shorturl.asia', 'rebrandly.com', 'short.gy',
  'tny.im', 'chilp.it', 'qr.io', 'flowcode.com', 'linktr.ee',
]);

/**
 * Places where anyone can publish a page under the service's name within
 * minutes, for free: developer hosting, tunnels to a private computer,
 * dynamic addresses and IPFS gateways. Rare in genuine email.
 */
const OPEN_HOSTING = [
  'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com', 'ngrok.io', 'ngrok.app', 'ngrok-free.app', 'ngrok-free.dev',
  'loca.lt', 'serveo.net', 'lhr.life', 'localhost.run', 'github.io', 'gitlab.io', 'vercel.app', 'netlify.app',
  'web.app', 'firebaseapp.com', 'glitch.me', 'herokuapp.com', 'onrender.com', 'replit.app', 'repl.co', 'replit.dev',
  'surge.sh', 'azurewebsites.net', 'azurestaticapps.net', 'blob.core.windows.net', 'web.core.windows.net',
  'azureedge.net', 'appspot.com', 'run.app', 'deno.dev', 'fly.dev', 'railway.app', 'up.railway.app',
  '000webhostapp.com', 'infinityfreeapp.com', 'rf.gd', 'duckdns.org', 'ddns.net', 'hopto.org', 'zapto.org',
  'sytes.net', 'no-ip.org', 'dynv6.net', 'bubbleapps.io', 'softr.app', 'glide.page', 'typedream.app',
  'codesandbox.io', 'stackblitz.io', 'oraclecloudapps.com', 'backblazeb2.com', 'digitaloceanspaces.com',
  'ondigitalocean.app', 'translate.goog',
];
/** The same, where the service's own address is itself the gateway. */
const OPEN_HOSTING_WHOLE = ['ipfs.io', 'dweb.link', 'cf-ipfs.com', 'cloudflare-ipfs.com', 'nftstorage.link', 'w3s.link', 'gateway.pinata.cloud', 'storage.googleapis.com'];

/** Website builders: also free to anyone, but common for small businesses, so only noted. */
const SITE_BUILDERS = [
  'wixsite.com', 'wixstudio.com', 'weebly.com', 'blogspot.com', 'webflow.io', 'godaddysites.com', 'square.site',
  'notion.site', 'carrd.co', 'mystrikingly.com', 'jimdosite.com', 'yolasite.com', 'wordpress.com', 'framer.website',
  'framer.app', 'site123.me', 'webnode.page', 'tilda.ws', 'myshopify.com', 'canva.site', 'my.canva.site', 'gamma.site',
];
const SITE_BUILDERS_WHOLE = ['sites.google.com', 'telegra.ph'];

export interface FreeHost {
  /** The service's own name, such as "pages.dev". */
  service: string;
  /** The part of the address the page's author chose. */
  chosen: string;
  kind: 'open' | 'builder';
}

/** If the host is a page on a free hosting service, which one. */
export function freeHostOf(host: string): FreeHost | null {
  const match = (list: string[], whole: boolean) =>
    list.find((service) => host.endsWith(`.${service}`) || (whole && host === service));
  const pick = (service: string | undefined, kind: FreeHost['kind']): FreeHost | null =>
    service ? { service, chosen: host === service ? '' : host.slice(0, -service.length - 1), kind } : null;
  return (
    pick(match(OPEN_HOSTING, false), 'open') ??
    pick(match(OPEN_HOSTING_WHOLE, true), 'open') ??
    pick(match(SITE_BUILDERS, false), 'builder') ??
    pick(match(SITE_BUILDERS_WHOLE, true), 'builder')
  );
}

/** File-sharing and form services: the real content sits behind the link, where it cannot be checked. */
const SHARE_DOMAINS = new Set([
  'sharepoint.com', '1drv.ms', 'dropbox.com', 'dropboxusercontent.com', 'box.com', 'wetransfer.com', 'we.tl',
  'mega.nz', 'mediafire.com', 'docsend.com', 'jotform.com', 'typeform.com', 'forms.gle', 'sendspace.com',
  'pcloud.com', 'egnyte.com', 'sharefile.com', 'hightail.com', 'transfernow.net', 'smash.gg', 'fromsmash.com',
  'filemail.com', 'gofile.io', 'anonfiles.com', 'file.io', 'pixeldrain.com', 'tally.so', 'surveymonkey.com',
  'formstack.com', 'cognitoforms.com', 'wufoo.com', 'airtable.com', 'evernote.com', 'onenote.com',
]);
const SHARE_HOSTS = new Set([
  'photos.app.goo.gl',
  'drive.google.com', 'docs.google.com', 'onedrive.live.com', 'forms.office.com', 'forms.cloud.microsoft',
  'forms.microsoft.com', 'acrobat.adobe.com', 'documentcloud.adobe.com', 'www.icloud.com',
]);

export function isShareService(host: string, domain: string | null): boolean {
  return SHARE_HOSTS.has(host) || (!!domain && SHARE_DOMAINS.has(domain));
}

/** Short links that can only lead into one service, so they hide nothing about where they go. */
export const SINGLE_SERVICE_SHORT_HOSTS = new Set(['photos.app.goo.gl', 'maps.app.goo.gl']);

/** Endings that are also everyday file types, so a site name reads like a file name. */
export const FILE_LIKE_ENDINGS = ['zip', 'mov'];
