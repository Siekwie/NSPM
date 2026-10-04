// Chrome native-messaging host: the browser starts this process when the extension
// connects. It relays JSON messages between the extension and the local agent (starting
// the agent if needed) and forwards agent events (lock/unlock/change) to the extension.
//
// Wire format (both directions): 4-byte little-endian length + UTF-8 JSON.

import { connect } from '../agent/client.js';

const MAX_OUT = 1024 * 1024; // Chrome's limit for host -> extension messages

export function encodeMessage(obj) {
  const json = Buffer.from(JSON.stringify(obj), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32LE(json.length, 0);
  return Buffer.concat([len, json]);
}

/** Incremental decoder: feed chunks, get complete messages back. */
export function createDecoder(onMessage) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32LE(0);
      if (buf.length < 4 + len) break;
      const body = buf.subarray(4, 4 + len).toString('utf8');
      buf = buf.subarray(4 + len);
      onMessage(JSON.parse(body));
    }
  };
}

export async function runNativeHost({ input = process.stdin, output = process.stdout, home } = {}) {
  const write = (obj) => {
    let msg = encodeMessage(obj);
    if (msg.length > MAX_OUT) msg = encodeMessage({ id: obj.id, error: 'Response too large for the browser; use the vault app instead', code: 'TOO_LARGE' });
    output.write(msg);
  };
  let clientPromise = null;
  const client = () => (clientPromise ||= connect({ home }).catch((e) => {
    clientPromise = null;
    throw e;
  }));
  let unsubscribe = null;

  const handle = async (msg) => {
    if (msg.type === 'subscribe') {
      const c = await client().catch(() => null);
      if (!c) return write({ event: { type: 'disconnected' } });
      unsubscribe?.();
      unsubscribe = c.subscribe((event) => {
        if (event.type === 'disconnected') {
          clientPromise = null;
          setTimeout(() => handle({ type: 'subscribe' }), 2000);
        }
        write({ event });
      });
      return;
    }
    try {
      const result = await (await client()).call(msg.method, msg.params);
      write({ id: msg.id, result });
    } catch (e) {
      if (e.code === 'AGENT_DOWN') clientPromise = null;
      write({ id: msg.id, error: e.message, code: e.code || 'ERROR' });
    }
  };

  input.on('data', createDecoder((m) => handle(m).catch((e) => write({ id: m.id, error: e.message }))));
  input.on('end', () => {
    unsubscribe?.();
    process.exit(0);
  });
}
