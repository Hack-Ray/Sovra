export interface CryptoPort {
  keyPackage(): Promise<Uint8Array>;
  createGroup(keyPackage: Uint8Array): Promise<Uint8Array>;
  join(welcome: Uint8Array): Promise<void>;
  encrypt(plaintext: Uint8Array): Promise<Uint8Array>;
  decrypt(ciphertext: Uint8Array): Promise<Uint8Array>;
  createCommit(): Promise<Uint8Array>;
  applyCommit(accepted: Uint8Array): Promise<Uint8Array>;
  close(): void;
}

export type CryptoOperation =
  | { name: "keyPackage" | "createCommit" }
  | { name: "createGroup" | "join" | "encrypt" | "decrypt" | "applyCommit"; bytes: Uint8Array };

export interface CryptoRequest {
  id: string;
  operation: CryptoOperation;
}

export type CryptoReply =
  | { id: string; ok: true; bytes: Uint8Array }
  | { id: string; ok: false };

export function openCryptoPort(profile: string): CryptoPort {
  if (!profile || profile.length > 256) throw new Error("Invalid crypto profile");

  const worker = new Worker(new URL("./crypto.worker.ts", import.meta.url), { type: "module" });
  const pending = new Map<string, {
    resolve: (bytes: Uint8Array) => void;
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
    if (reply.ok) task.resolve(reply.bytes);
    else task.reject(new Error("Crypto operation failed or could not be confirmed"));
  });
  worker.postMessage({ profile });

  function request(operation: CryptoOperation): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
      if (closed) {
        reject(new Error("Crypto worker unavailable"));
        return;
      }
      const id = crypto.randomUUID();
      pending.set(id, { resolve, reject });
      try {
        const message: CryptoRequest = { id, operation };
        worker.postMessage(message);
      } catch (error) {
        pending.delete(id);
        reject(error);
      }
    });
  }

  return {
    keyPackage: () => request({ name: "keyPackage" }),
    createGroup: (bytes) => request({ name: "createGroup", bytes }),
    join: async (bytes) => { await request({ name: "join", bytes }); },
    encrypt: (bytes) => request({ name: "encrypt", bytes }),
    decrypt: (bytes) => request({ name: "decrypt", bytes }),
    createCommit: () => request({ name: "createCommit" }),
    applyCommit: (bytes) => request({ name: "applyCommit", bytes }),
    close,
  };
}
