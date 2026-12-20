import { commitOperationPrefix, receiveOperationPrefix, receiveOperationV2Prefix, validOperationId } from "./operation-id";
import type { CryptoOperation, CryptoReply, CryptoRequest } from "./port";
import { encodeReceivedDecryption } from "./receive-result";
import { EncryptedSnapshotStore } from "./storage";

interface MlsDevice {
  key_package(): Uint8Array;
  create_group(bytes: Uint8Array): Uint8Array;
  join(bytes: Uint8Array): void;
  encrypt(bytes: Uint8Array): Uint8Array;
  decrypt(bytes: Uint8Array): Uint8Array;
  decrypt_received(bytes: Uint8Array, epochBound: bigint): Uint8Array | undefined;
  create_commit(): Uint8Array;
  apply_commit(bytes: Uint8Array): Uint8Array;
  pending_commit(): Uint8Array;
  snapshot(): Uint8Array;
  free(): void;
}

interface MlsModule {
  default(): Promise<unknown>;
  Device: {
    new (profile: string): MlsDevice;
    restore(bytes: Uint8Array): MlsDevice;
  };
}

type PeerMessage =
  | { kind: "probe"; sender: string; id: string }
  | { kind: "offer"; generation: string; receiver: string; id: string }
  | { kind: "execute"; generation: string; sender: string; request: CryptoRequest }
  | { kind: "reply"; generation: string; receiver: string; reply: CryptoReply };

const worker = globalThis as unknown as {
  onmessage: ((event: MessageEvent) => void) | null;
  postMessage(message: CryptoReply): void;
};

const probeInterval = 100;
const operationTimeout = 15_000;
let wasm: Promise<MlsModule> | undefined;

function loadWasm(): Promise<MlsModule> {
  if (!wasm) {
    const path = new URL("/crypto-wasm/sovra_client_wasm.js", globalThis.location.href);
    wasm = import(/* @vite-ignore */ path.href).then(async (module: MlsModule) => {
      await module.default();
      return module;
    }).catch(() => {
      wasm = undefined;
      throw new Error("Crypto module unavailable");
    });
  }
  return wasm;
}

function invoke(device: MlsDevice, operation: Exclude<CryptoOperation, { name: "decryptReceived" }>): Uint8Array {
  switch (operation.name) {
    case "keyPackage": return device.key_package();
    case "createGroup": return device.create_group(operation.bytes);
    case "join": device.join(operation.bytes); return new Uint8Array();
    case "encrypt": return device.encrypt(operation.bytes);
    case "decrypt": return device.decrypt(operation.bytes);
    case "createCommit": return device.create_commit();
    case "applyCommit": return device.apply_commit(operation.bytes);
  }
}

async function commandDigest(command: CryptoOperation): Promise<string> {
  if (!("bytes" in command)) return "";
  const hash = await crypto.subtle.digest("SHA-256", new Uint8Array(command.bytes));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function start(profile: string) {
  const identity = crypto.randomUUID();
  const name = `sovra-mls:${profile}`;
  const channel = new BroadcastChannel(name);
  let leader: { generation: string; execute: (request: CryptoRequest) => Promise<CryptoReply> } | undefined;
  const local = new Map<string, {
    request: CryptoRequest;
    generation?: string;
    probe: ReturnType<typeof setInterval>;
    timeout: ReturnType<typeof setTimeout>;
  }>();

  function complete(reply: CryptoReply) {
    const task = local.get(reply.id);
    if (!task) return;
    clearInterval(task.probe);
    clearTimeout(task.timeout);
    local.delete(reply.id);
    worker.postMessage(reply);
  }

  function useLeader(request: CryptoRequest) {
    const task = local.get(request.id);
    if (!task || task.generation || !leader) return false;
    task.generation = leader.generation;
    clearInterval(task.probe);
    void leader.execute(request).then(complete);
    return true;
  }

  function send(message: PeerMessage) {
    channel.postMessage(message);
  }

  channel.onmessage = ({ data }: MessageEvent<PeerMessage>) => {
    if (!data || typeof data !== "object") return;
    switch (data.kind) {
      case "probe":
        if (leader) send({ kind: "offer", generation: leader.generation, receiver: data.sender, id: data.id });
        break;
      case "offer": {
        if (data.receiver !== identity || typeof data.generation !== "string" || !data.generation) return;
        const task = local.get(data.id);
        if (!task || task.generation) return;
        task.generation = data.generation;
        clearInterval(task.probe);
        send({ kind: "execute", generation: data.generation, sender: identity, request: task.request });
        break;
      }
      case "execute": {
        if (!leader || data.generation !== leader.generation || !data.request?.operation) return;
        const { generation, sender } = data;
        void leader.execute(data.request).then((reply) =>
          send({ kind: "reply", generation, receiver: sender, reply }));
        break;
      }
      case "reply":
        if (data.receiver !== identity || !data.reply || !data.generation) return;
        if (local.get(data.reply.id)?.generation === data.generation) {
          complete(data.reply);
        }
        break;
    }
  };

  worker.onmessage = ({ data }: MessageEvent<CryptoRequest>) => {
    const probe = () => {
      if (!useLeader(data)) send({ kind: "probe", sender: identity, id: data.id });
    };
    local.set(data.id, {
      request: data,
      probe: setInterval(probe, probeInterval),
      timeout: setTimeout(() => complete({ id: data.id, ok: false }), operationTimeout),
    });
    probe();
  };

  void navigator.locks.request(name, async () => {
    const generation = crypto.randomUUID();
    let store: EncryptedSnapshotStore | undefined;
    let device: MlsDevice | undefined;
    let queue = Promise.resolve();

    async function getDevice(storage: EncryptedSnapshotStore, create: boolean): Promise<MlsDevice | undefined> {
      if (device) return device;
      const snapshot = await storage.load();
      if (snapshot === null && !create) return undefined;
      const module = await loadWasm();
      device = snapshot === null ? new module.Device(profile) : module.Device.restore(snapshot);
      return device;
    }

    function discardDevice() {
      const invalid = device;
      device = undefined;
      try {
        invalid?.free();
      } catch {
        // Restore from the last committed snapshot even if WASM cleanup traps.
      }
    }

    async function execute(request: CryptoRequest): Promise<CryptoReply> {
      const { id, operation } = request;
      try {
        if ("operationId" in operation && !validOperationId(operation.operationId)) {
          return { id, ok: false };
        }
        if (operation.name === "execute") {
          const name = operation.command.name;
          if (operation.operationId.startsWith(receiveOperationV2Prefix) !== (name === "decryptReceived") ||
              (operation.operationId.startsWith(receiveOperationPrefix) && name !== "decrypt") ||
              (operation.operationId.startsWith(commitOperationPrefix) && name !== "applyCommit")) {
            return { id, ok: false };
          }
        }
        store ??= await EncryptedSnapshotStore.open(profile);
        if (operation.name === "pendingCommit") {
          const packet = (await getDevice(store, false))?.pending_commit();
          return { id, ok: true, value: packet?.length ? packet : null };
        }
        if (operation.name === "confirm") {
          const receive = operation.operationId.startsWith(receiveOperationV2Prefix);
          if ((operation.received && !receive) || (!operation.received && receive && !operation.requireConfirmed)) {
            return { id, ok: false };
          }
          await store.confirm(operation.operationId, operation.requireConfirmed);
          return { id, ok: true, value: null };
        }

        const receipt = await store.loadResult(operation.operationId);
        if (operation.name === "isConfirmed") {
          return { id, ok: true, value: receipt === "confirmed" };
        }
        if (operation.name === "recover") {
          const value = receipt && receipt !== "confirmed" ? {
            operation: receipt.operation, bytes: receipt.bytes,
          } : null;
          return { id, ok: true, value };
        }
        if (operation.name !== "execute" || receipt === "confirmed") return { id, ok: false };

        const { command, operationId } = operation;
        const digest = await commandDigest(command);
        if (receipt) {
          if (receipt.operation !== command.name || receipt.digest !== digest) return { id, ok: false };
          return { id, ok: true, value: command.name === "decryptReceived" ? null : receipt.bytes };
        }

        const current = await getDevice(store, command.name !== "decryptReceived");
        if (!current) return { id, ok: false };
        if (command.name === "decryptReceived") {
          // The bound only decides retry versus unreadable, so it is not part
          // of the stored digest: a saved result is already final.
          const plaintext = current.decrypt_received(command.bytes, command.epochBound);
          const result = { id: operationId, receipt: { operation: command.name, digest, bytes: encodeReceivedDecryption(plaintext) } };
          if (plaintext === undefined) {
            discardDevice();
            await store.saveUnreadableResult(result);
          } else {
            await store.save(current.snapshot(), result);
          }
          return { id, ok: true, value: null };
        }
        const bytes = invoke(current, command);
        await store.save(current.snapshot(), { id: operationId, receipt: { operation: command.name, digest, bytes } });
        return { id, ok: true, value: bytes };
      } catch {
        discardDevice();
        return { id, ok: false };
      }
    }

    leader = {
      generation,
      execute(request) {
        const result = queue.then(() => execute(request));
        queue = result.then(() => undefined);
        return result;
      },
    };
    for (const task of local.values()) useLeader(task.request);

    // The browser releases this lock when the dedicated worker terminates.
    await new Promise<never>(() => {});
  }).catch(() => {
    for (const id of local.keys()) complete({ id, ok: false });
  });
}

worker.onmessage = ({ data }: MessageEvent<{ profile: string }>) => {
  if (navigator.locks && typeof BroadcastChannel === "function") {
    start(data.profile);
  } else {
    worker.onmessage = ({ data }: MessageEvent<CryptoRequest>) =>
      worker.postMessage({ id: data.id, ok: false });
  }
};
