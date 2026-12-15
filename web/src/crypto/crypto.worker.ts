import type { CryptoOperation, CryptoReply, CryptoRequest } from "./port";
import { EncryptedSnapshotStore } from "./storage";

interface MlsDevice {
  key_package(): Uint8Array;
  create_group(bytes: Uint8Array): Uint8Array;
  join(bytes: Uint8Array): void;
  encrypt(bytes: Uint8Array): Uint8Array;
  decrypt(bytes: Uint8Array): Uint8Array;
  create_commit(): Uint8Array;
  apply_commit(bytes: Uint8Array): Uint8Array;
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
    });
  }
  return wasm;
}

function invoke(device: MlsDevice, operation: CryptoOperation): Uint8Array {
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

    async function execute(request: CryptoRequest): Promise<CryptoReply> {
      try {
        const module = await loadWasm();
        store ??= await EncryptedSnapshotStore.open(profile);
        if (!device) {
          const snapshot = await store.load();
          device = snapshot === null ? new module.Device(profile) : module.Device.restore(snapshot);
        }
        const bytes = invoke(device, request.operation);
        await store.save(device.snapshot());
        return { id: request.id, ok: true, bytes };
      } catch {
        device?.free();
        device = undefined;
        return { id: request.id, ok: false };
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
