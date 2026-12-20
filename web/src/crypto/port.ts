import { validOperationId } from "./operation-id";
import { decodeReceivedDecryption, type ReceivedDecryption } from "./receive-result";

export type { ReceivedDecryption } from "./receive-result";

export interface CryptoResult {
  operation: CryptoOperation["name"];
  bytes: Uint8Array;
}

export interface CryptoPort {
  keyPackage(id: string): Promise<Uint8Array>;
  createGroup(id: string, keyPackage: Uint8Array): Promise<Uint8Array>;
  join(id: string, welcome: Uint8Array): Promise<void>;
  encrypt(id: string, plaintext: Uint8Array): Promise<Uint8Array>;
  decrypt(id: string, ciphertext: Uint8Array): Promise<Uint8Array>;
  /** `epochBound` is the gateway's sequencer epoch for this delivery (ADR-0008). */
  decryptReceived(id: string, ciphertext: Uint8Array, epochBound: bigint): Promise<void>;
  createCommit(id: string): Promise<Uint8Array>;
  applyCommit(id: string, accepted: Uint8Array): Promise<Uint8Array>;
  recover(id: string): Promise<CryptoResult | null>;
  isConfirmed(id: string): Promise<boolean>;
  /** For decrypt, the callback must durably write to MessageStore before returning. */
  confirm(id: string, persistDecryption?: (plaintext: Uint8Array) => Promise<void>): Promise<void>;
  confirmReceived(id: string, persist: (result: ReceivedDecryption) => Promise<void>): Promise<void>;
  pendingCommit(): Promise<Uint8Array | null>;
  close(): void;
}

export type CryptoOperation =
  | { name: "keyPackage" | "createCommit" }
  | { name: "decryptReceived"; bytes: Uint8Array; epochBound: bigint }
  | { name: "createGroup" | "join" | "encrypt" | "decrypt" | "applyCommit"; bytes: Uint8Array };

export type CryptoRequestOperation =
  | { name: "execute"; operationId: string; command: CryptoOperation }
  | { name: "recover"; operationId: string }
  | { name: "isConfirmed"; operationId: string }
  | { name: "confirm"; operationId: string; requireConfirmed: boolean; received?: true }
  | { name: "pendingCommit" };

export interface CryptoRequest {
  id: string;
  operation: CryptoRequestOperation;
}

type ReplyValue = Uint8Array | CryptoResult | boolean | null;

export type CryptoReply =
  | { id: string; ok: true; value: ReplyValue }
  | { id: string; ok: false };

export function openCryptoPort(profile: string): CryptoPort {
  if (!profile || profile.length > 256) throw new Error("Invalid crypto profile");

  const worker = new Worker(new URL("./crypto.worker.ts", import.meta.url), { type: "module" });
  const pending = new Map<string, {
    resolve: (value: ReplyValue) => void;
    reject: (error: Error) => void;
  }>();
  let closed = false;

  function close() {
    if (closed) return;
    closed = true;
    worker.terminate();
    for (const { reject } of pending.values()) reject(new Error("Crypto worker unavailable"));
    pending.clear();
  }

  worker.addEventListener("error", close);
  worker.addEventListener("messageerror", close);
  worker.addEventListener("message", (event: MessageEvent<CryptoReply>) => {
    const reply = event.data;
    const task = pending.get(reply.id);
    if (!task) return;
    pending.delete(reply.id);
    if (reply.ok) task.resolve(reply.value);
    else task.reject(new Error("Crypto operation failed or could not be confirmed"));
  });
  worker.postMessage({ profile });

  function request(operation: CryptoRequestOperation): Promise<ReplyValue> {
    return new Promise((resolve, reject) => {
      if ("operationId" in operation && !validOperationId(operation.operationId)) {
        reject(new Error("Invalid crypto operation ID"));
        return;
      }
      if (closed) {
        reject(new Error("Crypto worker unavailable"));
        return;
      }
      const id = crypto.randomUUID();
      pending.set(id, { resolve, reject });
      try {
        const message: CryptoRequest = { id, operation };
        worker.postMessage(message);
      } catch {
        pending.delete(id);
        reject(new Error("Crypto worker unavailable"));
      }
    });
  }

  async function execute(operationId: string, command: CryptoOperation): Promise<Uint8Array> {
    const result = await request({ name: "execute", operationId, command });
    if (!(result instanceof Uint8Array)) throw new Error("Unexpected crypto reply");
    return result;
  }

  async function recover(operationId: string): Promise<CryptoResult | null> {
    const result = await request({ name: "recover", operationId });
    if (result instanceof Uint8Array || typeof result === "boolean") throw new Error("Unexpected crypto reply");
    return result;
  }

  return {
    keyPackage: (id) => execute(id, { name: "keyPackage" }),
    createGroup: (id, bytes) => execute(id, { name: "createGroup", bytes }),
    join: async (id, bytes) => { await execute(id, { name: "join", bytes }); },
    encrypt: (id, bytes) => execute(id, { name: "encrypt", bytes }),
    decrypt: (id, bytes) => execute(id, { name: "decrypt", bytes }),
    async decryptReceived(operationId, bytes, epochBound) {
      if (typeof epochBound !== "bigint" || epochBound < 0n || epochBound > 0xffff_ffff_ffff_ffffn) {
        throw new TypeError("Invalid epoch bound");
      }
      const command = { name: "decryptReceived" as const, bytes, epochBound };
      const result = await request({ name: "execute", operationId, command });
      if (result !== null) throw new Error("Unexpected crypto reply");
    },
    createCommit: (id) => execute(id, { name: "createCommit" }),
    applyCommit: (id, bytes) => execute(id, { name: "applyCommit", bytes }),
    recover,
    async isConfirmed(operationId) {
      const result = await request({ name: "isConfirmed", operationId });
      if (typeof result !== "boolean") throw new Error("Unexpected crypto reply");
      return result;
    },
    async confirm(operationId, persistDecryption) {
      const result = await recover(operationId);
      if (result?.operation === "decryptReceived") {
        throw new Error("Received decryption requires receive confirmation");
      }
      if (result?.operation === "decrypt") {
        if (!persistDecryption) throw new Error("Decryption must be stored before confirmation");
        try {
          await persistDecryption(result.bytes);
        } catch {
          throw new Error("Unable to store decrypted message");
        }
      }
      await request({ name: "confirm", operationId, requireConfirmed: result === null });
    },
    async confirmReceived(operationId, persist) {
      const result = await recover(operationId);
      if (result) {
        if (result.operation !== "decryptReceived") throw new Error("Unexpected crypto reply");
        const decrypted = decodeReceivedDecryption(result.bytes);
        try {
          await persist(decrypted);
        } catch {
          throw new Error("Unable to store received message");
        }
      }
      await request({ name: "confirm", operationId, requireConfirmed: result === null, received: true });
    },
    async pendingCommit() {
      const result = await request({ name: "pendingCommit" });
      if (result === null || result instanceof Uint8Array) return result;
      throw new Error("Unexpected crypto reply");
    },
    close,
  };
}
