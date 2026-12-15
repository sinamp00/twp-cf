// Runs the real bridge page script in a Node vm with a fake Telegram app on
// one side and real RelaySession objects (with fake DC sockets) on the other.
import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { randomBytes } from "node:crypto";
import { bridgePage } from "./bridge.js";
import { RelaySession } from "./session.js";
import { FRAME, INITIAL_WINDOW, encodeFrame, parseFrames, u32 } from "./protocol.js";
import { clientHello, fakeDcSocket } from "./test/relay-harness.js";

const SECRET_HEX = "0123456789abcdef0123456789abcdef";
const tick = () => new Promise((r) => setImmediate(r));

async function startBridge({ maxStreams = 6, maxShards = 4, failShard = -1 } = {}) {
  const html = await bridgePage("proxy.test", "boot", { maxStreams, maxShards }).text();
  let script = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)[1];
  script = script.replace('"shardIdleMs":30000', '"shardIdleMs":50');
  const sessions = new Map(); const created = [];
  const toApp = [];
  let listener = null;
  const parent = {};
  const ctx = { waitUntil() {}, storage: { put: async () => {}, get: async () => Date.now() + 1e6, delete: async () => {} } };
  class FakeWebSocket {
    static OPEN = 1;
    constructor(url, proto) {
      this.readyState = 0; this.bufferedAmount = 0;
      const token = proto.slice("tproxy-v1.".length);
      const session = sessions.get(token);
      session.ws = { readyState: 1, send: (buf) => { const copy = buf.slice().buffer; setImmediate(() => this.readyState === 1 && this.onmessage?.({ data: copy })); }, close: () => {} };
      this.session = session;
      setImmediate(() => { this.readyState = 1; this.onopen?.(); });
    }
    send(data) { const copy = data.slice(0); setImmediate(() => this.session.enqueueMessage(copy)); }
    close() { if (this.readyState === 3) return; this.readyState = 3; this.session.shutdown("client_close"); setImmediate(() => this.onclose?.({})); }
  }
  const fetch = async (url, init) => {
    if (init.method === "DELETE") { sessions.get(init.headers.Authorization.slice(7))?.shutdown("delete"); return { ok: true }; }
    const token = randomBytes(32).toString("base64url");
    const session = new RelaySession(ctx, { PROXY_SECRET: SECRET_HEX, MAX_STREAMS: String(maxStreams) }, () => fakeDcSocket({ tcpWrites: 0 }));
    sessions.set(token, session); created.push(session);
    if (created.length - 1 === failShard) return { ok: false, headers: { get: () => null } };
    return { ok: true, headers: { get: (h) => ({ "X-Carrier-Mode": "websocket", "X-Session-Token": token })[h] ?? null }, arrayBuffer: async () => encodeFrame(FRAME.WELCOME, 0).buffer.slice(0) };
  };
  const sandbox = {
    location: { hash: "" }, history: { replaceState() {} }, parent, fetch, WebSocket: FakeWebSocket,
    addEventListener: (type, fn) => { if (type === "message") listener = fn; },
    URL, URLSearchParams, AbortController, ArrayBuffer, DataView, Uint8Array, setTimeout, clearTimeout, Error, Map, Promise,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(script, sandbox);
  const port = { onmessage: null, start() {}, close() {}, postMessage(v) { toApp.push(v); } };
  listener({ source: parent, data: { t: "tproxy-init", v: 1 }, ports: [port], origin: "http://127.0.0.1:5000" });
  const send = (buf) => port.onmessage({ data: buf });
  return { send, toApp, sessions: created };
}

async function echoThroughBridge({ streams, bytes, ...opts }) {
  const b = await startBridge(opts);
  b.send(encodeFrame(FRAME.HELLO, 0, new Uint8Array([1])).buffer.slice(0));
  const app = new Map(); let done = 0, closedEarly = [];
  for (let id = 1; id <= streams; id++) {
    const h = clientHello(2), data = randomBytes(bytes);
    app.set(id, { data, wire: Buffer.concat([h.wire, h.enc.update(data)]), sent: 0, credit: INITIAL_WINDOW, dec: h.dec, got: [], n: 0 });
    b.send(encodeFrame(FRAME.OPEN, id).buffer.slice(0));
  }
  const pump = (id) => {
    const s = app.get(id);
    while (s.sent < s.wire.length && s.credit) {
      const n = Math.min(s.credit, 32 * 1024, s.wire.length - s.sent);
      b.send(encodeFrame(FRAME.DATA, id, s.wire.subarray(s.sent, s.sent + n)).buffer.slice(0));
      s.sent += n; s.credit -= n;
    }
  };
  for (const id of app.keys()) pump(id);
  const deadline = Date.now() + 20000;
  while (done + closedEarly.length < streams && Date.now() < deadline) {
    await tick();
    for (const buf of b.toApp.splice(0)) {
      if (!(buf instanceof ArrayBuffer)) continue;
      for (const f of parseFrames(new Uint8Array(buf))) {
        const s = app.get(f.streamId);
        if (!s) continue;
        if (f.type === FRAME.WINDOW) { s.credit += new DataView(f.payload.buffer, f.payload.byteOffset).getUint32(0); pump(f.streamId); }
        else if (f.type === FRAME.CLOSE) { closedEarly.push(f.streamId); app.delete(f.streamId); }
        else if (f.type === FRAME.DATA) {
          s.got.push(s.dec.update(f.payload)); s.n += f.payload.length;
          b.send(encodeFrame(FRAME.WINDOW, f.streamId, u32(f.payload.length)).buffer.slice(0));
          if (s.n === s.data.length) { assert.ok(Buffer.concat(s.got).equals(s.data), "echo " + f.streamId); done++; }
        }
      }
    }
  }
  return { b, done, closedEarly, app };
}

test("bridge spreads 14 streams over several sessions, none refused", async () => {
  const { b, done, closedEarly, app } = await echoThroughBridge({ streams: 14, bytes: 256 * 1024 });
  assert.deepEqual(closedEarly, []);
  assert.equal(done, 14);
  assert.ok(b.sessions.length >= 3 && b.sessions.length <= 4, "sessions " + b.sessions.length);
  for (const s of b.sessions) assert.ok(s.streams.size <= 6);
  // Close every stream: helper sessions retire after the idle timeout.
  for (const id of app.keys()) b.send(encodeFrame(FRAME.CLOSE, id).buffer.slice(0));
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(b.sessions.filter((s) => !s.closed).length, 1, "only the primary session stays open");
});

test("a failed helper session closes only its own streams", async () => {
  const { done, closedEarly } = await echoThroughBridge({ streams: 6, bytes: 64 * 1024, failShard: 1 });
  // Streams 5-6 went to the failed helper; the app sees CLOSE for them, the rest work.
  assert.deepEqual(closedEarly.sort(), [5, 6]);
  assert.equal(done, 4);
});

test("with one shard allowed, behaviour matches the old single session", async () => {
  const { b, done, closedEarly } = await echoThroughBridge({ streams: 8, bytes: 64 * 1024, maxShards: 1 });
  assert.equal(b.sessions.length, 1);
  assert.equal(done, 6);
  assert.deepEqual(closedEarly.sort(), [7, 8]);
});
