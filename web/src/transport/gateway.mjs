// Transport spike. Authentication and durable envelope storage stay with the caller.
const sendLimit = 1024 * 1024;
// The server adds delivery metadata to the original envelope.
const receiveLimit = sendLimit + 256;
// Default gateway window of 256 deliveries, plus replies and control frames.
const socketBufferFrames = 512;
const encoder = new TextEncoder();

async function* frames(stream) {
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const prefix = new Uint8Array(4);
  let buffer = prefix;
  let offset = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      for (let i = 0; i < value.length;) {
        const count = Math.min(buffer.length - offset, value.length - i);
        buffer.set(value.subarray(i, i + count), offset);
        offset += count;
        i += count;
        if (offset !== buffer.length) continue;
        offset = 0;
        if (buffer === prefix) {
          const size = new DataView(prefix.buffer).getUint32(0);
          if (!size || size > receiveLimit) throw Error("invalid frame length");
          buffer = new Uint8Array(size);
        } else {
          yield decoder.decode(buffer);
          buffer = prefix;
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}

async function openQuic(transport) {
  await transport.ready;
  const streams = transport.incomingBidirectionalStreams.getReader();
  const { value, done } = await streams.read();
  streams.releaseLock();
  if (done) throw Error("no gateway stream");
  const writer = value.writable.getWriter();
  return {
    kind: "webtransport",
    incoming: frames(value.readable),
    async send(frame) {
      const data = encoder.encode(JSON.stringify(frame));
      if (data.length > sendLimit) throw Error("frame too large");
      const packet = new Uint8Array(data.length + 4);
      new DataView(packet.buffer).setUint32(0, data.length);
      packet.set(data, 4);
      await writer.write(packet);
    },
    close: () => transport.close()
  };
}

async function* socketFrames(stream) {
  const reader = stream.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      yield value;
    }
  } finally {
    reader.releaseLock();
  }
}

function openSocket(url) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(url);
    const incoming = new ReadableStream({
      start(controller) {
        socket.onmessage = ({ data }) => {
          if (typeof data !== "string" || data.length > receiveLimit || controller.desiredSize <= 0) {
            socket.close();
            return;
          }
          controller.enqueue(data);
        };
        socket.onclose = () => {
          reject(Error("WebSocket closed"));
          controller.close();
        };
        socket.onerror = () => reject(Error("WebSocket unavailable"));
      }
    }, { highWaterMark: socketBufferFrames });
    socket.onopen = () => resolve({
      kind: "websocket",
      incoming: socketFrames(incoming),
      async send(frame) {
        const data = JSON.stringify(frame);
        if (socket.readyState !== 1 || encoder.encode(data).length > sendLimit) {
          throw Error("WebSocket send unavailable");
        }
        socket.send(data);
      },
      close: () => socket.close()
    });
  });
}

export async function connectGateway(origin = location.origin, record = reason => console.info(reason)) {
  const url = new URL("/gateway", origin);
  if (url.protocol !== "https:") throw Error("HTTPS required");
  let transport;
  let timer;
  let reason = "unsupported";
  if (typeof WebTransport === "function") {
    reason = "handshake_failed";
    try {
      transport = new WebTransport(url.href);
      transport.closed.catch(() => {});
      const deadline = new Promise((_, reject) => {
        timer = setTimeout(() => {
          reason = "timeout";
          reject(Error("WebTransport timeout"));
        }, 2500);
      });
      return await Promise.race([openQuic(transport), deadline]);
    } catch {
      transport?.close();
    } finally {
      clearTimeout(timer);
    }
  }
  record(reason);
  url.protocol = "wss:";
  return openSocket(url.href);
}

// authenticate signs each fresh challenge on the device. pending() returns
// durable unaccepted envelopes, retaining their original IDs across retries.
export async function runGateway({ origin, authenticate, groups, pending, onFrame, signal, record }) {
  let attempt = 0;
  while (!signal.aborted) {
    let channel;
    let started;
    const close = () => channel?.close();
    try {
      channel = await connectGateway(origin, record);
      if (signal.aborted) return;
      signal.addEventListener("abort", close, { once: true });
      started = Date.now();
      for await (const raw of channel.incoming) {
        if (signal.aborted) return;
        let frame;
        try {
          frame = JSON.parse(raw);
        } catch {
          throw Error("invalid gateway frame");
        }
        if (frame.type === "challenge") {
          await channel.send(await authenticate(frame.nonce));
        } else if (frame.type === "ready") {
          for (const group of groups()) await channel.send({ type: "resume", group });
          for (const envelope of await pending()) await channel.send(envelope);
          await onFrame(frame, channel.send);
        } else {
          await onFrame(frame, channel.send);
          if (frame.type === "refused") {
            if (["replaced", "unauthorized"].includes(frame.reason)) return;
            break;
          }
        }
      }
    } catch {
      // Rejoin from the server cursor. Never log a native error or a frame.
    } finally {
      signal.removeEventListener("abort", close);
      close();
    }
    if (signal.aborted) return;
    if (started && Date.now() - started >= 60000) attempt = 0;
    const delay = Math.random() * Math.min(60000, 1000 * 2 ** attempt++);
    await new Promise(resolve => {
      const done = () => {
        clearTimeout(timer);
        signal.removeEventListener("abort", done);
        resolve();
      };
      const timer = setTimeout(done, delay);
      signal.addEventListener("abort", done, { once: true });
    });
  }
}
