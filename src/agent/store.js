// Owns the vault file and the unlocked in-memory state.

import fs from 'node:fs';
import { EventEmitter } from 'node:events';
import * as C from '../core/crypto.js';
import * as V from '../core/vault.js';
import { ensureHome, writeFileAtomic } from './paths.js';

export class LockedError extends Error {
  constructor() {
    super('Vault is locked');
    this.code = 'LOCKED';
  }
}

export class VaultStore extends EventEmitter {
  constructor(p, { kdf = {} } = {}) {
    super();
    this.p = p;
    this.kdf = kdf; // overrides, e.g. faster params in tests
    this.header = null;
    this.dek = null;
    this.data = null;
    this.writing = Promise.resolve();
  }

  exists() {
    return fs.existsSync(this.p.vault);
  }

  get unlocked() {
    return !!this.data;
  }

  readFile() {
    return JSON.parse(fs.readFileSync(this.p.vault, 'utf8'));
  }

  async init(password) {
    if (this.exists()) throw new Error('A vault already exists');
    if (!password || password.length < 8) throw new Error('Use a master password with at least 8 characters');
    ensureHome(this.p.home);
    const { header, dek } = await C.createKeyHeader(password, this.kdf);
    this.header = header;
    this.dek = dek;
    this.data = V.emptyVault();
    await this.save();
    this.emit('unlock');
  }

  async unlock(password) {
    if (!this.exists()) throw Object.assign(new Error('No vault yet'), { code: 'NO_VAULT' });
    const file = this.readFile();
    const dek = await C.unwrapKey(file, password);
    this.data = C.decryptVault(file, dek);
    this.header = C.headerOf(file);
    this.dek = dek;
    // Housekeeping on unlock: drop trash older than 30 days.
    if (V.purgeTrash(this.data)) await this.save();
    this.emit('unlock');
  }

  lock() {
    if (!this.data) return;
    this.data = null;
    this.dek = null;
    this.emit('lock');
  }

  require() {
    if (!this.data) throw new LockedError();
    return this.data;
  }

  /** Persist the current state (serialised so concurrent saves never interleave). */
  save() {
    const run = async () => {
      this.require();
      const file = C.encryptVault(this.header, this.dek, this.data);
      this.header = C.headerOf(file);
      if (this.exists()) fs.copyFileSync(this.p.vault, this.p.backup);
      writeFileAtomic(this.p.vault, JSON.stringify(file));
      this.emit('change');
      return file;
    };
    const next = this.writing.then(run, run);
    this.writing = next.catch(() => {});
    return next;
  }

  /** Apply a change to the decrypted data and persist it. */
  async mutate(fn) {
    const data = this.require();
    const result = await fn(data);
    await this.save();
    return result;
  }

  currentFile() {
    this.require();
    return C.encryptVault(this.header, this.dek, this.data);
  }

  async changePassword(current, next) {
    this.require();
    if (!next || next.length < 8) throw new Error('Use a master password with at least 8 characters');
    await C.unwrapKey(this.readFile(), current); // proves knowledge of the current password
    const header = await C.wrapKey(this.header.vaultId, this.dek, next, this.kdf);
    this.header = { ...header, rev: this.header.rev };
    await this.save();
  }

  /** Switch to another device's key material (used when linking sync). */
  adoptKey(header, dek) {
    const { data, ...h } = header;
    this.header = { ...h, rev: this.header?.rev || 0 };
    this.dek = dek;
  }
}
