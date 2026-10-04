// Optional end-to-end encrypted sync (NSPM Pro).
//
// The server only ever stores the same encrypted vault file that sits on disk. Merging
// happens here, on the device, after decrypting with the vault key. Devices that share a
// vault share its data key (DEK); the first time a device links to an existing remote
// vault it unwraps the remote DEK with the master password and adopts it.

import * as C from '../core/crypto.js';
import * as V from '../core/vault.js';
import { readJson, writeFileAtomic } from './paths.js';

export class SyncError extends Error {
  constructor(message, code, status) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export class SyncClient {
  constructor(store, p, { fetchImpl = globalThis.fetch } = {}) {
    this.store = store;
    this.p = p;
    this.fetch = fetchImpl;
    this.running = null;
    this.timer = null;
    this.intervalMs = 0; // remembered by start() so configure() can restart the timer after disable()
  }

  config() {
    return readJson(this.p.device, {})?.sync || null;
  }

  saveConfig(sync) {
    const dev = readJson(this.p.device, {}) || {};
    dev.sync = sync;
    writeFileAtomic(this.p.device, JSON.stringify(dev, null, 2));
  }

  status() {
    const c = this.config();
    if (!c?.url) return { enabled: false };
    return { enabled: true, url: c.url, account: c.account || '', lastSyncAt: c.lastSyncAt || 0, lastError: c.lastError || '', remoteRev: c.remoteRev || 0 };
  }

  async request(method, body) {
    const c = this.config();
    if (!c?.url) throw new SyncError('Sync is not set up', 'SYNC_OFF');
    let res;
    try {
      res = await this.fetch(new URL('/v1/vault', c.url), {
        method,
        headers: { authorization: `Bearer ${c.token}`, 'content-type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(20000),
      });
    } catch (e) {
      throw new SyncError(`Cannot reach sync server: ${e.message}`, 'OFFLINE');
    }
    const json = await res.json().catch(() => ({}));
    if (res.status === 402) throw new SyncError(json.error || 'Sync requires an active NSPM Pro plan', 'PAYMENT_REQUIRED', 402);
    if (res.status === 401) throw new SyncError('Sync token rejected', 'UNAUTHORIZED', 401);
    return { status: res.status, json };
  }

  /** Verify credentials and plan before saving them. */
  async configure({ url, token }) {
    if (!/^https?:\/\//.test(url || '')) throw new SyncError('Enter the sync server URL (https://…)', 'BAD_URL');
    const u = new URL(url);
    if (u.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) {
      throw new SyncError('Sync servers must use https (plain http is only allowed for localhost)', 'BAD_URL');
    }
    const prev = this.config();
    this.saveConfig({ url: u.origin, token });
    try {
      const res = await this.fetch(new URL('/v1/account', u.origin), { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000) });
      const json = await res.json().catch(() => ({}));
      if (res.status === 401) throw new SyncError('Sync token rejected', 'UNAUTHORIZED', 401);
      if (res.status === 402 || json.plan !== 'pro') throw new SyncError('This account has no active NSPM Pro plan', 'PAYMENT_REQUIRED', 402);
      this.saveConfig({ url: u.origin, token, account: json.email || '' });
      if (!this.timer && this.intervalMs) this.start(this.intervalMs); // disable() stopped it
      return this.status();
    } catch (e) {
      this.saveConfig(prev);
      if (e instanceof SyncError) throw e;
      throw new SyncError(`Cannot reach sync server: ${e.message}`, 'OFFLINE');
    }
  }

  disable() {
    this.saveConfig(null);
    clearInterval(this.timer);
    this.timer = null;
  }

  /** Run one sync round. Concurrent callers share the same round. */
  sync(opts = {}) {
    if (!this.running) this.running = this.#sync(opts).finally(() => (this.running = null));
    return this.running;
  }

  async #sync({ password } = {}) {
    const store = this.store;
    store.require();
    const c = this.config();
    if (!c?.url) return this.status();
    try {
      for (let attempt = 0; attempt < 4; attempt++) {
        const got = await this.request('GET');
        if (got.status === 404) {
          const file = await store.save();
          const put = await this.request('PUT', { file, baseRev: 0 });
          if (put.status === 409) continue;
          this.#record({ remoteRev: put.json.rev });
          return this.status();
        }
        if (got.status !== 200) throw new SyncError(got.json.error || `Sync server error ${got.status}`, 'SERVER', got.status);
        const remote = got.json.file;
        let remoteData;
        let adopted = false;
        if (remote.vaultId !== store.header.vaultId) {
          // First link of this device to an existing remote vault.
          if (!password) throw new SyncError('Enter your master password once to link this device', 'NEEDS_PASSWORD');
          let dek;
          try {
            dek = await C.unwrapKey(remote, password);
          } catch {
            throw new SyncError('That password does not unlock the synced vault', 'WRONG_PASSWORD');
          }
          remoteData = C.decryptVault(remote, dek);
          store.adoptKey(C.headerOf(remote), dek);
          adopted = true;
        } else {
          remoteData = C.decryptVault(remote, store.dek);
          // Master password changed on another device: take over the new key wrapping.
          if ((remote.keyUpdatedAt || 0) > (store.header.keyUpdatedAt || 0)) {
            store.adoptKey(C.headerOf(remote), store.dek);
            adopted = true;
          }
        }
        const merged = V.mergeVaults(store.data, remoteData);
        const localChanged = V.vaultFingerprint(merged) !== V.vaultFingerprint(store.data);
        store.data = merged;
        const file = localChanged || adopted ? await store.save() : store.currentFile();
        const remoteStale = V.vaultFingerprint(merged) !== V.vaultFingerprint(remoteData) || (store.header.keyUpdatedAt || 0) > (remote.keyUpdatedAt || 0);
        if (!remoteStale) {
          this.#record({ remoteRev: got.json.rev });
          return { ...this.status(), changed: localChanged };
        }
        const put = await this.request('PUT', { file, baseRev: got.json.rev });
        if (put.status === 409) continue; // someone pushed meanwhile: merge again
        if (put.status !== 200) throw new SyncError(put.json.error || `Sync server error ${put.status}`, 'SERVER', put.status);
        this.#record({ remoteRev: put.json.rev });
        return { ...this.status(), changed: localChanged };
      }
      throw new SyncError('Sync kept conflicting, try again', 'CONFLICT');
    } catch (e) {
      this.#record({ lastError: e.message }, false);
      throw e;
    }
  }

  #record(patch, ok = true) {
    const c = this.config();
    if (!c) return;
    this.saveConfig({ ...c, ...patch, ...(ok ? { lastSyncAt: Date.now(), lastError: '' } : {}) });
  }

  /** Background sync while unlocked: every few minutes and shortly after local changes. */
  start(intervalMs = 5 * 60 * 1000) {
    this.intervalMs = intervalMs;
    clearInterval(this.timer);
    this.timer = setInterval(() => this.auto(), intervalMs);
    this.timer.unref?.();
  }

  auto() {
    // Also called from the agent's change debounce and vault.unlock, timer or not.
    if (!this.config()?.url || !this.store.unlocked) return;
    this.sync().catch(() => {});
  }
}
