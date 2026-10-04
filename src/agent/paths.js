import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const BIN = path.join(ROOT, 'bin', 'nspm.js');

/** Where NSPM keeps its files. Override with NSPM_HOME (tests, portable installs). */
export function nspmHome() {
  if (process.env.NSPM_HOME) return path.resolve(process.env.NSPM_HOME);
  if (process.platform === 'win32') return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'nspm');
  if (process.platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'nspm');
  return path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), '.local', 'share'), 'nspm');
}

export function paths(home = nspmHome()) {
  return {
    home,
    vault: path.join(home, 'vault.nspm'),
    backup: path.join(home, 'vault.nspm.bak'),
    agent: path.join(home, 'agent.json'),
    device: path.join(home, 'device.json'),
    log: path.join(home, 'agent.log'),
  };
}

export function ensureHome(home) {
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(home, 0o700);
  } catch {}
}

/** Write a file atomically with owner-only permissions. */
export function writeFileAtomic(file, contents) {
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, contents, { mode: 0o600 });
  try {
    const fd = fs.openSync(tmp, 'r+');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
  } catch {}
  fs.renameSync(tmp, file);
}

export function readJson(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}
