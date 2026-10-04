// Talk to the local agent, starting it in the background if needed.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { paths as resolvePaths, readJson, ensureHome, BIN, ROOT } from './paths.js';
import { ping, health } from './server.js';

const LOCAL_VERSION = readJson(path.join(ROOT, 'package.json'), {}).version || '0.0.0';
const LOG_ROTATE_BYTES = 1024 * 1024;

export class AgentError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

export class AgentClient {
  constructor(info) {
    this.info = info;
    this.base = `http://127.0.0.1:${info.port}`;
  }

  async call(method, params = {}) {
    let res;
    try {
      res = await fetch(`${this.base}/rpc`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${this.info.token}` },
        body: JSON.stringify({ method, params }),
      });
    } catch (e) {
      throw new AgentError(`Cannot reach the nspm agent: ${e.message}`, 'AGENT_DOWN');
    }
    const json = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    if (json.error) throw new AgentError(json.error, json.code || 'ERROR');
    return json.result;
  }

  /** Subscribe to agent events (lock/unlock/change). Returns an abort function. */
  subscribe(onEvent) {
    const ctrl = new AbortController();
    (async () => {
      try {
        const res = await fetch(`${this.base}/events`, { headers: { authorization: `Bearer ${this.info.token}` }, signal: ctrl.signal });
        const dec = new TextDecoder();
        let buf = '';
        for await (const chunk of res.body) {
          buf += dec.decode(chunk, { stream: true });
          let i;
          while ((i = buf.indexOf('\n\n')) >= 0) {
            const block = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const line = block.split('\n').find((l) => l.startsWith('data: '));
            if (line) onEvent(JSON.parse(line.slice(6)));
          }
        }
      } catch {}
      if (!ctrl.signal.aborted) onEvent({ type: 'disconnected' });
    })();
    return () => ctrl.abort();
  }
}

export async function connect({ home, autostart = true, timeoutMs = 10000 } = {}) {
  const p = resolvePaths(home);
  let info = readJson(p.agent);
  const h = info?.port ? await health(info) : null;
  if (h) {
    if (!h.version || h.version === LOCAL_VERSION) return new AgentClient(info);
    // Stale agent from before an upgrade: it still runs the old code. Replace it.
    if (!autostart) throw new AgentError(`The nspm agent is running an old version (${h.version}); run "nspm agent stop"`, 'AGENT_STALE');
    await stopAgentProcess(info);
  }
  if (!autostart) throw new AgentError('The nspm agent is not running', 'AGENT_DOWN');
  startAgentProcess(p, home);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 100));
    info = readJson(p.agent);
    if (info?.port && (await ping(info))) return new AgentClient(info);
  }
  throw new AgentError(`The nspm agent did not start (see ${p.log})`, 'AGENT_DOWN');
}

/** SIGTERM a running agent and wait (up to timeoutMs) until it stops answering. */
export async function stopAgentProcess(info, timeoutMs = 5000) {
  try {
    process.kill(info.pid, 'SIGTERM');
  } catch {}
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!(await ping(info))) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

export function startAgentProcess(p, home) {
  ensureHome(p.home);
  // Simple rotation: one previous log is kept, nothing grows forever.
  try {
    if (fs.statSync(p.log).size > LOG_ROTATE_BYTES) fs.renameSync(p.log, `${p.log}.1`);
  } catch {}
  const log = fs.openSync(p.log, 'a', 0o600);
  const child = spawn(process.execPath, [BIN, 'agent'], {
    detached: true,
    stdio: ['ignore', log, log],
    windowsHide: true,
    env: { ...process.env, ...(home ? { NSPM_HOME: home } : {}) },
  });
  child.unref();
  fs.closeSync(log);
}
