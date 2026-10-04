// .env parsing/serialising and nspm:// secret references.
//
// A reference looks like   nspm://<item>/<field>   e.g.  nspm://Stripe live/secret
//   <item>  entry id, or title (case-insensitive), or env var name of an API key entry
//   <field> optional: secret | password | username | url | notes | <custom field name>
// References may be embedded: DATABASE_URL=postgres://app:${nspm://Prod DB/password}@db:5432/app

// Item names may contain spaces; a slash (encode as %2F) separates the field.
const REF_RE = /nspm:\/\/([^"'`}\n\/$]+)(?:\/([A-Za-z0-9_.-]+))?(?=$|["'`}\s])/g;

export function parseDotenv(text) {
  const out = [];
  const lines = String(text).replace(/\r\n?/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/);
    if (!m) continue;
    const key = m[1];
    let value = m[2];
    if (value.startsWith('"')) {
      // Double quoted: may span lines, supports \n escapes.
      let buf = value.slice(1);
      while (!/(^|[^\\])"\s*(#.*)?$/.test(buf) && i + 1 < lines.length) buf += '\n' + lines[++i];
      buf = buf.replace(/"\s*(#.*)?$/, '');
      value = buf.replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    } else if (value.startsWith("'")) {
      let buf = value.slice(1);
      while (!/'\s*(#.*)?$/.test(buf) && i + 1 < lines.length) buf += '\n' + lines[++i];
      value = buf.replace(/'\s*(#.*)?$/, '');
    } else {
      value = value.replace(/\s+#.*$/, '').trim();
    }
    out.push({ key, value });
  }
  return out;
}

export function dotenvToObject(text) {
  const o = {};
  for (const { key, value } of parseDotenv(text)) o[key] = value;
  return o;
}

export function quoteDotenv(value) {
  const v = String(value ?? '');
  if (/^[A-Za-z0-9_./:@+,=-]*$/.test(v)) return v;
  return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"';
}

export function quoteShell(value) {
  return "'" + String(value ?? '').replace(/'/g, `'\\''`) + "'";
}

export function serialize(vars, format = 'dotenv') {
  const entries = Object.entries(vars);
  if (format === 'json') return JSON.stringify(vars, null, 2) + '\n';
  if (format === 'shell') return entries.map(([k, v]) => `export ${k}=${quoteShell(v)}`).join('\n') + '\n';
  if (format === 'powershell') return entries.map(([k, v]) => `$env:${k} = '${String(v).replace(/'/g, "''")}'`).join('\n') + '\n';
  return entries.map(([k, v]) => `${k}=${quoteDotenv(v)}`).join('\n') + '\n';
}

export function hasReference(value) {
  return typeof value === 'string' && new RegExp(REF_RE.source).test(value);
}

/** List all references inside a string: [{ raw, item, field }]. */
export function findReferences(value) {
  const refs = [];
  if (typeof value !== 'string') return refs;
  for (const m of value.matchAll(new RegExp(REF_RE.source, 'g'))) {
    refs.push({ raw: m[0], item: safeDecode(m[1].trim()), field: m[2] || '' });
  }
  return refs;
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function makeReference(item, field) {
  const safe = String(item).replace(/["'`}/%$\n]/g, (c) => encodeURIComponent(c));
  return `nspm://${safe}${field ? '/' + field : ''}`;
}

/**
 * Replace references in a string using an async resolver(ref) -> string.
 * Supports ${nspm://...} interpolation and bare whole-value references.
 */
export async function substitute(value, resolver) {
  if (typeof value !== 'string' || !hasReference(value)) return value;
  const refs = findReferences(value);
  const resolved = new Map();
  for (const r of refs) if (!resolved.has(r.raw)) resolved.set(r.raw, await resolver(r));
  let out = value.replace(/\$\{(nspm:\/\/[^}]+)\}/g, (all, inner) => (resolved.has(inner) ? resolved.get(inner) : all));
  for (const [raw, val] of resolved) out = out.split(raw).join(val);
  return out;
}
