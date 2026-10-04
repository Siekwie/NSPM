// Generated from src/core/domain.js by scripts/build-extension.js. Do not edit.
// URL / domain helpers shared by the agent and the browser extension.
// We match credentials on the "site" (registrable domain, e.g. github.com for
// gist.github.com) by default, which is what users expect from browser managers.

// Common multi-label public suffixes. Not the full Public Suffix List, but it covers the
// suffixes people actually log in under; unknown ones fall back to the last two labels.
const MULTI_SUFFIXES = new Set(
  (
    'co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk ' +
    'com.au net.au org.au edu.au gov.au asn.au id.au ' +
    'co.nz org.nz net.nz govt.nz ac.nz ' +
    'co.jp ne.jp or.jp ac.jp go.jp ' +
    'com.br net.br org.br gov.br ' +
    'com.cn net.cn org.cn gov.cn ' +
    'co.in net.in org.in firm.in gen.in ind.in ' +
    'co.za org.za gov.za ' +
    'com.mx org.mx gob.mx ' +
    'com.ar com.co com.pe com.ve com.uy com.ec ' +
    'co.kr or.kr ' +
    'com.tr org.tr gen.tr ' +
    'com.sg com.my com.ph com.hk com.tw com.vn com.pk com.ng com.eg com.sa ' +
    'co.il org.il ac.il co.id or.id ac.id co.th in.th ' +
    'com.pl net.pl org.pl ' +
    'co.at or.at gv.at ' +
    'github.io gitlab.io herokuapp.com vercel.app netlify.app pages.dev workers.dev ' +
    'web.app firebaseapp.com azurewebsites.net cloudfront.net appspot.com blogspot.com ' +
    'fly.dev onrender.com repl.co glitch.me'
  ).split(' '),
);

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Schemes a browser executes instead of navigating to. No login lives there, and the UI
 * renders stored URLs as links, so they are never parsed or stored. Browsers strip
 * tab/newline from URLs before parsing ("java\tscript:"), so we do the same first.
 */
export function isUnsafeScheme(input) {
  const m = /^[\s\x00-\x1f]*([a-z0-9+.-]+):/i.exec(String(input ?? '').replace(/[\t\n\r]/g, ''));
  return !!m && /^(javascript|data|vbscript)$/i.test(m[1]);
}

/** Parse anything URL-ish ("github.com", "https://x.y/z") into a URL or null. */
export function parseUrl(input) {
  if (!input || typeof input !== 'string') return null;
  let s = input.trim();
  if (!s || isUnsafeScheme(s)) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    // chrome:/about:/file: pages parse (so siteKey() is '' for them) but never match a login.
    if (!u.hostname && !/^(chrome|about|file)/.test(u.protocol)) return null;
    return u;
  } catch {
    return null;
  }
}

export function hostnameOf(input) {
  const u = parseUrl(input);
  return u && u.hostname ? u.hostname.toLowerCase().replace(/\.$/, '') : '';
}

export function isIp(host) {
  return IPV4.test(host) || host.includes(':') || host.startsWith('[');
}

/** Registrable domain ("site"): accounts.google.co.uk -> google.co.uk. */
export function siteOf(input) {
  const host = hostnameOf(input);
  if (!host) return '';
  if (isIp(host) || !host.includes('.')) return host;
  const labels = host.split('.');
  const last2 = labels.slice(-2).join('.');
  if (labels.length >= 3 && MULTI_SUFFIXES.has(last2)) return labels.slice(-3).join('.');
  return last2;
}

/** Key used for per-site policies and grouping. Includes the port for localhost/IPs. */
export function siteKey(input) {
  const u = parseUrl(input);
  if (!u || !u.hostname) return '';
  const site = siteOf(input);
  if ((isIp(site) || !site.includes('.')) && u.port) return `${site}:${u.port}`;
  return site;
}

/**
 * Does a saved URL apply to the page URL?
 * mode 'site' (default): same registrable domain. mode 'host': exact hostname. mode 'exact': same origin+path prefix.
 */
export function urlMatches(savedUrl, pageUrl, mode = 'site') {
  const a = parseUrl(savedUrl);
  const b = parseUrl(pageUrl);
  if (!a || !b || !a.hostname || !b.hostname) return false;
  if (mode === 'exact') return a.origin === b.origin && b.pathname.startsWith(a.pathname);
  if (mode === 'host') return a.hostname === b.hostname && (a.port || '') === (b.port || '');
  // Never hand an https credential to a plain-http page of the same site (downgrade).
  if (a.protocol === 'https:' && b.protocol === 'http:' && !isLocal(b.hostname)) return false;
  return siteKey(savedUrl) === siteKey(pageUrl) && siteKey(pageUrl) !== '';
}

export function isLocal(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host.endsWith('.localhost');
}

/** Human friendly label for a URL: "github.com". */
export function displayHost(input) {
  const host = hostnameOf(input);
  return host.replace(/^www\./, '');
}

/** Normalised URL to store with a new login: origin only (paths change, origins rarely do). */
export function normalizeLoginUrl(input) {
  const u = parseUrl(input);
  if (!u || !u.hostname) return input || '';
  return u.origin;
}
