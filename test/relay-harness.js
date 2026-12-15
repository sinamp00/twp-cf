// End-to-end harness: fake Telegram app <-> real RelaySession <-> fake
// Telegram DC. Both fakes use node:crypto AES-CTR, an implementation that is
// independent of mtproxy.js, so a CTR position or key mistake breaks the echo.
import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { FRAME, INITIAL_WINDOW, encodeFrame, parseFrames, u32 } from "../protocol.js";

const SECRET_HEX = "0123456789abcdef0123456789abcdef";
const SECRET = Buffer.from(SECRET_HEX, "hex");
const ctr = (key, iv) => createCipheriv("aes-256-ctr", key, iv);
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
const rev = (b) => Buffer.from(b).reverse();

export function clientHello(dcId) {
  const nonce = randomBytes(64);
  nonce[0] = 0x11; nonce.writeUInt32LE(1, 4);
  nonce.writeUInt32LE(0xeeeeeeee, 56); nonce.writeInt16LE(dcId, 60);
  const material = nonce.subarray(8, 56), r = rev(material);
  const enc = ctr(sha256(material.subarray(0, 32), SECRET), material.subarray(32, 48));
  const dec = ctr(sha256(r.subarray(0, 32), SECRET), r.subarray(32, 48));
  const encrypted = enc.update(nonce);
  const wire = Buffer.from(nonce); encrypted.copy(wire, 56, 56);
  return { wire, enc, dec };
}

// A fake DC socket that decrypts the proxy's obfuscated2 handshake and echoes.
export function fakeDcSocket(stats) {
  let downCtrl, dcDec = null, dcEnc = null, head = Buffer.alloc(0), closedResolve;
  const readable = new ReadableStream({ type: "bytes", start(c) { downCtrl = c; } });
  const writable = new WritableStream({
    write(chunk) {
      let data = Buffer.from(chunk);
      stats.tcpWrites++;
      if (!dcDec) {
        head = Buffer.concat([head, data]);
        if (head.length < 64) return;
        const material = head.subarray(8, 56), r = rev(material);
        dcDec = ctr(material.subarray(0, 32), material.subarray(32, 48));
        dcEnc = ctr(r.subarray(0, 32), r.subarray(32, 48));
        const plain = dcDec.update(head.subarray(0, 64));
        if (plain.readUInt32LE(56) !== 0xeeeeeeee) throw new Error("DC saw bad handshake");
        data = head.subarray(64); head = null;
        if (!data.length) return;
      }
      const plain = dcDec.update(data);
      // Echo in pieces so the proxy sees several TCP reads.
      for (let off = 0; off < plain.length; off += 48 * 1024) {
        downCtrl.enqueue(new Uint8Array(dcEnc.update(plain.subarray(off, off + 48 * 1024))));
      }
    },
  });
  return {
    opened: Promise.resolve({}), closed: new Promise((r) => { closedResolve = r; }),
    readable, writable,
    close() { try { downCtrl.close(); } catch {} closedResolve(); },
  };
}

/**
 * Opens `streams` streams, uploads `bytesPerStream` random bytes on each in
 * frames of random size, and checks the decrypted echo matches byte for byte.
 */
export async function runEcho(RelaySession, { streams = 3, bytesPerStream = 1 << 20, maxFrame = 64 * 1024 } = {}) {
  const stats = { tcpWrites: 0, wsMessages: 0, windowFrames: 0 };
  const app = new Map();
  let resolveDone, rejectDone, finished = 0;
  const done = new Promise((res, rej) => { resolveDone = res; rejectDone = rej; });
  let session;
  // Like a real WebSocket: each message is its own event-loop task.
  const deliver = (buf) => setImmediate(() => session.enqueueMessage(buf));
  const ws = {
    readyState: 1,
    send(buf) {
      stats.wsMessages++;
      for (const f of parseFrames(new Uint8Array(buf))) {
        const s = app.get(f.streamId);
        if (f.type === FRAME.BYE) return rejectDone(new Error("BYE " + new TextDecoder().decode(f.payload)));
        if (!s) continue;
        if (f.type === FRAME.WINDOW) { stats.windowFrames++; s.credit += new DataView(f.payload.buffer, f.payload.byteOffset, 4).getUint32(0); pump(f.streamId); }
        else if (f.type === FRAME.CLOSE) rejectDone(new Error("stream " + f.streamId + " closed early"));
        else if (f.type === FRAME.DATA) {
          s.got.push(s.dec.update(f.payload)); s.gotBytes += f.payload.length;
          deliver(encodeFrame(FRAME.WINDOW, f.streamId, u32(f.payload.length)).buffer);
          if (s.gotBytes === s.data.length) {
            if (!Buffer.concat(s.got).equals(s.data)) return rejectDone(new Error("echo mismatch on stream " + f.streamId));
            if (++finished === streams) resolveDone();
          }
        }
      }
    },
    close() {},
  };
  const ctx = { waitUntil() {}, storage: { put: async () => {}, get: async () => Date.now() + 1e6, delete: async () => {} } };
  session = new RelaySession(ctx, { PROXY_SECRET: SECRET_HEX }, () => fakeDcSocket(stats));
  session.ws = ws;

  function pump(id) {
    const s = app.get(id);
    while (s.sent < s.wire.length && s.credit > 0) {
      const n = Math.min(s.credit, 1 + Math.floor(Math.random() * maxFrame), s.wire.length - s.sent);
      deliver(encodeFrame(FRAME.DATA, id, s.wire.subarray(s.sent, s.sent + n)).buffer);
      s.sent += n; s.credit -= n;
    }
  }
  const started = performance.now();
  for (let id = 1; id <= streams; id++) {
    const hello = clientHello(2);
    const data = randomBytes(bytesPerStream);
    const wire = Buffer.concat([hello.wire, hello.enc.update(data)]);
    app.set(id, { data, wire, sent: 0, credit: INITIAL_WINDOW, dec: hello.dec, got: [], gotBytes: 0 });
    deliver(encodeFrame(FRAME.OPEN, id).buffer);
    pump(id);
  }
  const timeout = setTimeout(() => rejectDone(new Error("timeout")), 60000);
  try { await done; } finally { clearTimeout(timeout); session.shutdown("test_done"); }
  return { ms: performance.now() - started, ...stats };
}
