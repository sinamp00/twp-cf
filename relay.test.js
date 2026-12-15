import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, randomBytes } from "node:crypto";
import { AesCtrStream } from "./mtproxy.js";
import { RelaySession } from "./session.js";
import { runEcho } from "./test/relay-harness.js";

test("AesCtrStream matches node aes-256-ctr across ragged chunk splits", async () => {
  for (let round = 0; round < 20; round++) {
    const key = randomBytes(32), iv = randomBytes(16);
    // Start near a counter carry to exercise addBlocks.
    iv.fill(0xff, 12);
    const data = randomBytes(1 + Math.floor(Math.random() * 300000));
    const expected = createCipheriv("aes-256-ctr", key, iv).update(data);
    const stream = new AesCtrStream(key, iv);
    const parts = [];
    for (let off = 0; off < data.length;) {
      const n = Math.min(data.length - off, [1, 3, 15, 16, 17, 31, 4096, 65537][Math.floor(Math.random() * 8)]);
      parts.push(Buffer.from(await stream.crypt(data.subarray(off, off + n))));
      off += n;
    }
    assert.ok(Buffer.concat(parts).equals(expected), "round " + round);
  }
});

test("relay echoes through real framing and crypto (3 streams)", async () => {
  const r = await runEcho(RelaySession, { streams: 3, bytesPerStream: 1 << 20 });
  assert.ok(r.tcpWrites > 0);
});

test("relay survives a full 6-stream session with uploads above the window", async () => {
  await runEcho(RelaySession, { streams: 6, bytesPerStream: 5 << 20, maxFrame: 256 * 1024 });
});
