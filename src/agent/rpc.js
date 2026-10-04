// Every operation the UI, the CLI and the browser extension can ask the agent for.

import * as V from '../core/vault.js';
import * as C from '../core/crypto.js';
import { generate, entropyOf, estimateStrength } from '../core/generator.js';
import { siteKey, parseUrl, normalizeLoginUrl, displayHost } from '../core/domain.js';
import { importAny, exportCsv } from '../core/importers.js';
import { looksSecret, detectSecret, toEnvName } from '../core/secrets.js';
import { makeReference } from '../core/envfile.js';

export class RpcError extends Error {
  constructor(message, code = 'BAD_REQUEST') {
    super(message);
    this.code = code;
  }
}

const need = (v, name) => {
  if (v === undefined || v === null || v === '') throw new RpcError(`${name} is required`);
  return v;
};

function siteFromParams(p) {
  const site = p.site || siteKey(p.url || '');
  if (!site) throw new RpcError('A valid url or site is required');
  return site;
}

function weakIds(data) {
  return V.liveEntries(data)
    .filter((e) => e.type === 'login' && e.password && estimateStrength(e.password).score < 2)
    .map((e) => e.id);
}

/** { code, expiresAt, period } for a login with a TOTP secret, otherwise undefined. */
function totpOf(e) {
  if (!e?.totp) return undefined;
  try {
    return V.totpCode(e);
  } catch (err) {
    throw new RpcError(`Two-factor code could not be computed: ${err.message}`, 'BAD_TOTP');
  }
}

/** Build the handler table for an agent instance. */
export function createMethods(agent) {
  const { store, sync } = agent;
  const data = () => store.require();
  const mutate = (fn) => store.mutate(fn);

  return {
    // --- lifecycle -------------------------------------------------------------------
    'status': () => ({
      initialized: store.exists(),
      locked: !store.unlocked,
      vaultPath: store.p.vault,
      version: agent.version,
      sync: sync.status(),
      settings: store.unlocked ? V.getSettings(store.data) : undefined,
      stats: store.unlocked ? V.stats(store.data) : undefined,
    }),
    'vault.init': async ({ password }) => {
      await store.init(need(password, 'password'));
      return { ok: true };
    },
    'vault.unlock': async ({ password }) => {
      need(password, 'password');
      if (store.unlocked) {
        // Another client already unlocked: still check the password so a wrong one is
        // reported (and backed off) the same way instead of silently "succeeding".
        await C.unwrapKey(store.header, password);
        return { ok: true };
      }
      await store.unlock(password);
      sync.auto();
      return { ok: true };
    },
    'vault.lock': () => {
      store.lock();
      return { ok: true };
    },
    'vault.changePassword': async ({ current, next }) => {
      await store.changePassword(need(current, 'current'), need(next, 'next'));
      sync.auto();
      return { ok: true };
    },

    // --- entries ---------------------------------------------------------------------
    'entries.list': ({ query = '', type, tag, trash, limit } = {}) => {
      const d = data();
      const entries = V.search(d, query, { type, tag, trash, limit }).map(V.summarize);
      const stats = V.stats(d);
      const tags = [...new Set(V.liveEntries(d).flatMap((e) => e.tags || []))].sort();
      return { entries, stats: { ...stats, weak: weakIds(d) }, tags };
    },
    'entries.get': ({ id }) => {
      const e = V.getEntry(data(), need(id, 'id'));
      if (!e) throw new RpcError('Entry not found', 'NOT_FOUND');
      // A TOTP setup that cannot be computed (e.g. merged in from another device) must not make
      // the entry unopenable: the editor shows the parse error itself and lets the user fix it.
      let totp;
      try {
        totp = totpOf(e);
      } catch {}
      return { entry: e, strength: e.password ? estimateStrength(e.password) : undefined, totp };
    },
    'entries.create': ({ entry }) => mutate((d) => ({ entry: V.addEntry(d, need(entry, 'entry')) })),
    'entries.update': ({ id, patch }) => mutate((d) => ({ entry: V.updateEntry(d, need(id, 'id'), patch || {}) })),
    'entries.delete': ({ id }) => mutate((d) => ({ entry: V.summarize(V.deleteEntry(d, need(id, 'id'))) })),
    'entries.restore': ({ id }) => mutate((d) => ({ entry: V.summarize(V.restoreEntry(d, need(id, 'id'))) })),
    'entries.emptyTrash': () => mutate((d) => ({ purged: V.purgeTrash(d, Date.now(), true) })),
    'entries.touch': ({ id }) => mutate((d) => ({ ok: !!V.touchEntry(d, need(id, 'id')) })),
    // Current two-factor code: { code, expiresAt, period }. Counts as using the entry.
    'totp.code': ({ id }) => {
      const d = data();
      const e = V.getEntry(d, need(id, 'id'));
      if (!e) throw new RpcError('Entry not found', 'NOT_FOUND');
      const totp = totpOf(e);
      if (!totp) throw new RpcError('This entry has no two-factor (TOTP) secret', 'NOT_FOUND');
      V.touchEntry(d, id);
      store.save().catch(() => {});
      return totp;
    },

    // --- generator -------------------------------------------------------------------
    'generator.generate': ({ options } = {}) => {
      const base = store.unlocked ? V.getSettings(store.data).generator : {};
      const opts = { ...base, ...(options || {}) };
      const password = generate(opts);
      return { password, entropy: Math.round(entropyOf(opts)), options: opts };
    },
    'generator.strength': ({ password }) => estimateStrength(password || ''),

    // --- browser integration ---------------------------------------------------------
    // One round-trip per page: what we know about the site and what the user wants done.
    'site.state': ({ url }) => {
      const site = siteKey(need(url, 'url'));
      if (!store.unlocked) return { site, locked: true, initialized: store.exists() };
      const d = data();
      const logins = site ? V.loginsFor(d, url).map(V.summarize) : [];
      const policies = {};
      for (const a of V.ACTIONS) policies[a] = V.getPolicy(d, site, a);
      return { site, locked: false, logins, policies, generator: V.getSettings(d).generator };
    },
    'site.fill': ({ url, id }) => {
      const d = data();
      const e = V.getEntry(d, need(id, 'id'));
      // The credential must belong to the page asking for it. Never fill across sites.
      if (!e || e.type !== 'login' || !V.loginsFor(d, need(url, 'url')).some((x) => x.id === id)) {
        throw new RpcError('This login does not belong to this site', 'FORBIDDEN');
      }
      V.touchEntry(d, id);
      store.save().catch(() => {});
      return { username: e.username, password: e.password, totp: totpOf(e) };
    },
    'site.capture': ({ url, username, password }) => {
      const d = data();
      const site = siteKey(need(url, 'url'));
      const verdict = V.classifyCapture(d, { url, username, password });
      return { site, ...verdict, policy: V.getPolicy(d, site, 'save') };
    },
    'site.save': ({ url, username = '', password, entryId, title }) =>
      mutate((d) => {
        need(password, 'password');
        if (entryId) {
          const e = V.getEntry(d, entryId);
          if (!e) throw new RpcError('Entry not found', 'NOT_FOUND');
          const patch = { password };
          if (username && !e.username) patch.username = username;
          return { entry: V.summarize(V.updateEntry(d, entryId, patch)), action: 'updated' };
        }
        const u = parseUrl(url);
        const entry = V.addEntry(d, { type: 'login', urls: u ? [normalizeLoginUrl(url)] : [], username, password, title: title || displayHost(url) });
        return { entry: V.summarize(entry), action: 'created' };
      }),
    'policy.set': ({ site, url, action, mode }) => {
      const key = siteFromParams({ site, url });
      return mutate((d) => ({ site: key, policy: V.setPolicy(d, key, action, mode ?? null) }));
    },
    'policy.list': () => ({ policies: V.listPolicies(data()) }),
    'policy.clear': ({ site }) =>
      mutate((d) => {
        for (const a of V.ACTIONS) if (d.policies[need(site, 'site')]?.[a]) V.setPolicy(d, site, a, null);
        return { ok: true };
      }),

    // --- settings / import / export --------------------------------------------------
    'settings.get': () => ({ settings: V.getSettings(data()) }),
    'settings.update': ({ patch }) =>
      mutate((d) => {
        const s = V.updateSettings(d, patch || {});
        agent.resetAutoLock();
        return { settings: s };
      }),
    'import': ({ text, filename }) =>
      mutate((d) => {
        const { entries, skipped, format } = importAny(need(text, 'text'), filename);
        // Skip exact duplicates so importing twice is harmless.
        const existing = new Set(V.liveEntries(d).map((e) => [e.type, e.title, e.username, e.password, e.secret].join('\u0000')));
        let imported = 0;
        let duplicates = 0;
        for (const input of entries) {
          const e = V.buildEntry(input);
          const key = [e.type, e.title, e.username, e.password, e.secret].join('\u0000');
          if (existing.has(key)) {
            duplicates++;
            continue;
          }
          existing.add(key);
          V.addEntry(d, input);
          imported++;
        }
        return { imported, skipped, duplicates, format };
      }),
    'export': ({ format = 'json' } = {}) => {
      const entries = V.liveEntries(data());
      if (format === 'csv') return { text: exportCsv(entries), filename: 'nspm-logins.csv' };
      return { text: JSON.stringify({ format: 'nspm-export', exportedAt: new Date().toISOString(), entries }, null, 2), filename: 'nspm-export.json' };
    },

    // --- developer -------------------------------------------------------------------
    'dev.resolve': ({ refs }) => {
      const d = data();
      const values = [];
      for (const r of need(refs, 'refs')) {
        const { entry, value } = V.resolveReference(d, r);
        values.push(value);
        V.touchEntry(d, entry.id);
      }
      store.save().catch(() => {});
      return { values };
    },
    'dev.secrets': ({ project } = {}) => {
      // All API keys of a project as env vars (for `nspm env --project x` / `nspm run -p x`).
      const d = data();
      const vars = {};
      for (const e of V.liveEntries(d)) {
        if (e.type !== 'apikey') continue;
        if (project && !e.tags.includes(String(project).toLowerCase())) continue;
        vars[e.envName] = e.secret;
      }
      return { vars };
    },
    'dev.importEnv': ({ vars, project, all = false }) =>
      mutate((d) => {
        const refs = {};
        let created = 0;
        let reused = 0;
        for (const { key, value } of need(vars, 'vars')) {
          if (!value || (!all && !looksSecret(key, value))) continue;
          const existing = V.liveEntries(d).find((e) => e.type === 'apikey' && e.secret === value);
          let e = existing;
          if (existing) reused++;
          else {
            const detected = detectSecret(value);
            e = V.addEntry(d, {
              type: 'apikey',
              title: project ? `${project} ${key}` : key,
              envName: toEnvName(key),
              service: detected?.service,
              secret: value,
              tags: project ? [project] : [],
            });
            created++;
          }
          refs[key] = makeReference(e.title, 'secret');
        }
        return { refs, created, reused };
      }),

    // --- sync (Pro) ------------------------------------------------------------------
    'sync.status': () => sync.status(),
    'sync.configure': async ({ url, token, password }) => {
      await sync.configure({ url: need(url, 'url'), token: need(token, 'token') });
      return sync.sync({ password });
    },
    'sync.now': ({ password } = {}) => sync.sync({ password }),
    'sync.disable': () => {
      sync.disable();
      return sync.status();
    },

    // --- UI --------------------------------------------------------------------------
    'ui.session': () => ({ url: agent.createUiLink() }),
  };
}

// Methods that work while the vault is locked.
export const PUBLIC_WHEN_LOCKED = new Set(['status', 'vault.init', 'vault.unlock', 'vault.lock', 'generator.generate', 'generator.strength', 'site.state', 'ui.session', 'sync.status']);
