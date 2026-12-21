// Run one browser-adapter scenario per Node process (cucumber-rs). Only
// transport metadata goes to stdout. QUIC itself is tested in Rust.
import assert from "node:assert/strict";
import { connectGateway, runGateway } from "../../src/transport/gateway.mjs";

const scenario = process.argv[2];
const origin = "https://localhost";
const reasons = [];
const record = reason => reasons.push(reason);
const timeout = setTimeout(() => process.exit(1), 6000);
const stop = new AbortController();
let attempts = 0;
let closed = false;
let cursor = 0;
const delivered = [];
const group = "00000000-0000-0000-0000-000000000001";
const resume = { type: "resume", group };

globalThis.WebTransport = class {
  ready = Promise.resolve();
  closed = new Promise(() => {});
  constructor(url) {
    assert.equal(url, origin + "/gateway");
    attempts++;
    if (scenario === "blocked") {
      this.ready = new Promise(() => {});
      return;
    }
    if (scenario === "failed" || scenario === "backlog") {
      this.ready = Promise.reject(Error("native error omitted"));
      return;
    }
    let controller;
    const readable = new ReadableStream({ start(c) { controller = c; } });
    const reply = frame => {
      const data = new TextEncoder().encode(JSON.stringify(frame));
      const bytes = new Uint8Array(4 + data.length);
      new DataView(bytes.buffer).setUint32(0, data.length);
      bytes.set(data, 4);
      controller.enqueue(bytes.slice(0, 2));
      controller.enqueue(bytes.slice(2));
    };
    const writable = new WritableStream({
      write(data) {
        assert.equal(new DataView(data.buffer).getUint32(0), data.length - 4);
        const frame = JSON.parse(new TextDecoder().decode(data.slice(4)));
        if (scenario === "udp") {
          assert.deepEqual(frame, resume);
          reply({ type: "ready" });
        } else if (frame.type === "authenticate") {
          assert.equal(frame.challenge, attempts);
          reply({ type: "ready" });
        } else if (frame.type === "resume") {
          assert.deepEqual(frame, resume);
          reply({ type: "deliver", seq: String(cursor + 1) });
        } else if (frame.type === "ack") {
          cursor = Number(frame.upto);
          controller.close(); // first connection drops after confirming #1
          if (cursor === 2) stop.abort();
        }
      }
    });
    this.incomingBidirectionalStreams = new ReadableStream({
      start(c) { c.enqueue({ readable, writable }); }
    });
    if (scenario === "switch") reply({ type: "challenge", nonce: attempts });
  }
  close() { closed = true; }
};

globalThis.WebSocket = class {
  readyState = 1;
  constructor(url) {
    assert.equal(url, "wss://localhost/gateway");
    assert.ok(closed);
    queueMicrotask(() => {
      this.onopen();
      if (scenario === "backlog") this.onmessage({ data: '{"type":"challenge"}' });
    });
  }
  send(data) {
    const frame = JSON.parse(data);
    if (scenario === "backlog") {
      if (frame.type === "authenticate") {
        this.onmessage({ data: JSON.stringify({ type: "ready" }) });
      } else if (frame.type === "resume") {
        for (let seq = 1; seq <= 256; seq++) {
          this.onmessage({ data: JSON.stringify({ type: "deliver", seq }) });
        }
        this.onmessage({ data: JSON.stringify({ type: "accepted" }) });
      }
      return;
    }
    assert.deepEqual(frame, resume);
    this.onmessage({ data: JSON.stringify({ type: "ready" }) });
  }
  close() {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.onclose();
  }
};

if (scenario === "backlog") {
  // Safari versions without an async iterator on ReadableStream still fall back.
  Object.defineProperty(ReadableStream.prototype, Symbol.asyncIterator, { value: undefined });
  await runGateway({
    origin, record, signal: stop.signal,
    groups: () => [group], pending: () => [],
    authenticate: () => ({ type: "authenticate" }),
    async onFrame(frame) {
      if (frame.type === "deliver") delivered.push(frame.seq);
      if (frame.type === "accepted") stop.abort();
    }
  });
  assert.deepEqual(delivered, Array.from({ length: 256 }, (_, index) => index + 1));
  assert.equal(attempts, 1);
  console.log(JSON.stringify({ attempts, received: delivered.length, reasons }));
} else if (scenario === "switch") {
  await runGateway({
    origin, record, signal: stop.signal,
    groups: () => [group], pending: () => [],
    authenticate: challenge => ({ type: "authenticate", challenge }),
    async onFrame(frame, send) {
      if (frame.type === "deliver") {
        delivered.push(frame.seq);
        await send({ type: "ack", group, upto: frame.seq });
      }
    }
  });
  assert.deepEqual(delivered, ["1", "2"]);
  assert.equal(attempts, 2);
  console.log(JSON.stringify({ attempts, cursor, reasons }));
} else {
  const start = performance.now();
  const channel = await connectGateway(origin, record);
  const elapsed = performance.now() - start;
  await channel.send(resume);
  const { value } = await channel.incoming[Symbol.asyncIterator]().next();
  assert.equal(JSON.parse(value).type, "ready");
  channel.close();
  if (scenario === "failed") assert.deepEqual(reasons, ["handshake_failed"]);
  console.log(JSON.stringify({ kind: channel.kind, elapsed, reasons }));
}
clearTimeout(timeout);
