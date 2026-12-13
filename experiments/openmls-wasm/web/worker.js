import init, { Device } from "./pkg/mls.js";

const devices = new Map();
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const initStart = performance.now();
const initialized = init().then(() => performance.now() - initStart);
let operations = Promise.resolve();

function peerOf(device) {
  return device === "alice" ? "bob" : "alice";
}

async function send(device, kind, body) {
  const response = await fetch(`/relay/${device}/${kind}`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body,
  });
  if (!response.ok) throw new Error("relay rejected packet");
}

async function receive(device, kind) {
  const response = await fetch(`/relay/${device}/${kind}`, { cache: "no-store" });
  if (response.status !== 200) throw new Error("no matching relay packet");
  return new Uint8Array(await response.arrayBuffer());
}

async function run({ device, operation, value }) {
  if (device !== "alice" && device !== "bob") throw new Error("unknown device label");
  const initMs = await initialized;
  if (!devices.has(device)) devices.set(device, new Device(device));
  const client = devices.get(device);
  switch (operation) {
    case "status":
      return { initMs };
    case "epoch":
      return Number(client.epoch());
    case "publishKeyPackage":
      await send(peerOf(device), "key-package", client.key_package());
      return null;
    case "createGroup":
      await send(peerOf(device), "welcome", client.create_group(await receive(device, "key-package")));
      return Number(client.epoch());
    case "join":
      client.join(await receive(device, "welcome"));
      return Number(client.epoch());
    case "send": {
      if (typeof value !== "string") throw new Error("expected a text message");
      const plaintext = encoder.encode(value);
      if (plaintext.length > 4096) throw new Error("prototype message exceeds 4096 bytes");
      const start = performance.now();
      const packet = client.encrypt(plaintext);
      const encryptMs = performance.now() - start;
      await send(peerOf(device), "message", packet);
      return { encryptMs, packetBytes: packet.length };
    }
    case "receive": {
      const packet = await receive(device, "message");
      const start = performance.now();
      const text = decoder.decode(client.decrypt(packet));
      return { text, decryptMs: performance.now() - start };
    }
    case "createCommit":
      await send(peerOf(device), "commit", client.create_commit());
      return Number(client.epoch());
    case "applyCommit":
      client.apply_commit(await receive(device, "commit"));
      return Number(client.epoch());
    default:
      throw new Error("unknown operation");
  }
}

self.onconnect = ({ ports: [port] }) => {
  port.onmessage = ({ data }) => {
    // Serialize the full operation across ports, including relay awaits.
    operations = operations.then(async () => {
      try {
        port.postMessage({ id: data.id, result: await run(data) });
      } catch (error) {
        port.postMessage({ id: data.id, error: error.message });
      }
    });
  };
};
