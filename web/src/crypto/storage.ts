import type { CryptoOperation } from "./port";

const databaseName = "sovra-mls";
const databaseVersion = 2;
const snapshotVersion = 1;
const initializationVectorLength = 12;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export interface OperationReceipt {
  operation: CryptoOperation["name"];
  digest: string;
  bytes: Uint8Array;
}

interface PendingResult {
  id: string;
  receipt: OperationReceipt;
}

interface Snapshot {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

interface StoredSnapshot {
  key: CryptoKey;
  snapshot: Snapshot;
}

function isSnapshot(value: unknown): value is Snapshot {
  return typeof value === "object" && value !== null &&
    "iv" in value && value.iv instanceof Uint8Array &&
    value.iv.buffer instanceof ArrayBuffer &&
    value.iv.byteLength === initializationVectorLength &&
    "ciphertext" in value && value.ciphertext instanceof ArrayBuffer &&
    value.ciphertext.byteLength >= 16;
}

function isOperation(value: unknown): value is OperationReceipt["operation"] {
  switch (value) {
    case "keyPackage":
    case "createGroup":
    case "join":
    case "encrypt":
    case "decrypt":
    case "decryptReceived":
    case "createCommit":
    case "applyCommit":
      return true;
    default:
      return false;
  }
}

function encodeReceipt({ operation, digest, bytes }: OperationReceipt): Uint8Array<ArrayBuffer> {
  const header = encoder.encode(JSON.stringify({ operation, digest }));
  // JSON escapes null bytes, leaving one unambiguous separator before the result.
  const encoded = new Uint8Array(header.length + 1 + bytes.length);
  encoded.set(header);
  encoded.set(bytes, header.length + 1);
  return encoded;
}

function decodeReceipt(encoded: Uint8Array): OperationReceipt {
  const end = encoded.indexOf(0);
  if (end === -1) throw new Error("Invalid MLS operation result");
  const { operation, digest } = JSON.parse(decoder.decode(encoded.subarray(0, end)));
  if (!isOperation(operation) || typeof digest !== "string") {
    throw new Error("Invalid MLS operation result");
  }
  return { operation, digest, bytes: encoded.slice(end + 1) };
}

async function encrypt(
  key: CryptoKey, additionalData: Uint8Array<ArrayBuffer>, bytes: Uint8Array,
): Promise<Snapshot> {
  const iv = crypto.getRandomValues(new Uint8Array(initializationVectorLength));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData }, key, new Uint8Array(bytes),
  );
  return { iv, ciphertext };
}

async function decrypt(
  key: CryptoKey, additionalData: Uint8Array<ArrayBuffer>, snapshot: Snapshot,
): Promise<Uint8Array<ArrayBuffer>> {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: snapshot.iv, additionalData }, key, snapshot.ciphertext,
  );
  return new Uint8Array(plaintext);
}

function transactionComplete(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(new Error("MLS snapshot storage transaction failed"));
  });
}

export class EncryptedSnapshotStore {
  private readonly additionalData: Uint8Array<ArrayBuffer>;
  private hasSnapshot = false;

  private constructor(
    private readonly database: IDBDatabase,
    private readonly profile: string,
  ) {
    this.additionalData = encoder.encode(
      JSON.stringify([databaseName, snapshotVersion, profile]),
    );
  }

  private resultAdditionalData(id: string): Uint8Array<ArrayBuffer> {
    return encoder.encode(JSON.stringify([databaseName, "result", 1, this.profile, id]));
  }

  static open(profile: string): Promise<EncryptedSnapshotStore> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(databaseName, databaseVersion);
      request.onupgradeneeded = (event) => {
        if (event.oldVersion === 0) {
          request.result.createObjectStore("keys");
          request.result.createObjectStore("snapshots");
        }
        request.result.createObjectStore("results");
      };
      request.onerror = () => reject(new Error("MLS snapshot storage could not be opened"));
      request.onsuccess = () => {
        const database = request.result;
        database.onversionchange = () => database.close();
        resolve(new EncryptedSnapshotStore(database, profile));
      };
    });
  }

  private async read(): Promise<StoredSnapshot | null> {
    const transaction = this.database.transaction(["keys", "snapshots"], "readonly");
    const completed = transactionComplete(transaction);
    const keyRequest = transaction.objectStore("keys").get(this.profile);
    const snapshotRequest = transaction.objectStore("snapshots").get(this.profile);
    await completed;

    const key: unknown = keyRequest.result;
    const snapshot: unknown = snapshotRequest.result;
    if (key === undefined && snapshot === undefined && !this.hasSnapshot) {
      const results = this.database.transaction("results");
      const checked = transactionComplete(results);
      const profileRange = IDBKeyRange.bound([this.profile], [this.profile, []]);
      const receipt = results.objectStore("results").getKey(profileRange);
      await checked;
      if (receipt.result !== undefined) throw new Error("MLS operation results have no snapshot");
      return null;
    }
    if (
      !(key instanceof CryptoKey) ||
      key.type !== "secret" ||
      key.extractable ||
      key.algorithm.name !== "AES-GCM" ||
      (key.algorithm as AesKeyAlgorithm).length !== 256 ||
      !key.usages.includes("encrypt") ||
      !key.usages.includes("decrypt") ||
      !isSnapshot(snapshot)
    ) {
      throw new Error("MLS snapshot storage contains an invalid key or snapshot");
    }

    this.hasSnapshot = true;
    return { key, snapshot };
  }

  async load(): Promise<Uint8Array | null> {
    const stored = await this.read();
    if (stored === null) {
      return null;
    }
    return decrypt(stored.key, this.additionalData, stored.snapshot);
  }

  async loadResult(id: string): Promise<OperationReceipt | "confirmed" | null> {
    const transaction = this.database.transaction("results");
    const completed = transactionComplete(transaction);
    const request = transaction.objectStore("results").get([this.profile, id]);
    await completed;
    const result: unknown = request.result;
    if (result === undefined) return null;
    if (result === "confirmed") return result;
    const stored = await this.read();
    if (!isSnapshot(result) || stored === null) throw new Error("Invalid MLS operation result");
    return decodeReceipt(await decrypt(stored.key, this.resultAdditionalData(id), result));
  }

  async save(bytes: Uint8Array, result: PendingResult): Promise<void> {
    const stored = await this.read();
    const key = stored?.key ?? await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const [snapshot, receipt] = await Promise.all([
      encrypt(key, this.additionalData, bytes),
      encrypt(key, this.resultAdditionalData(result.id), encodeReceipt(result.receipt)),
    ]);

    // The worker holds the profile lock for the lifetime of this store.
    const transaction = this.database.transaction(["keys", "snapshots", "results"], "readwrite", {
      durability: "strict",
    });
    const completed = transactionComplete(transaction);
    try {
      if (stored === null) {
        transaction.objectStore("keys").add(key, this.profile);
      }
      transaction.objectStore("snapshots").put(snapshot, this.profile);
      transaction.objectStore("results").add(receipt, [this.profile, result.id]);
    } catch {
      transaction.abort();
    }
    await completed;
    this.hasSnapshot = true;
  }

  async saveUnreadableResult(result: PendingResult): Promise<void> {
    const stored = await this.read();
    if (!stored) throw new Error("MLS snapshot storage is missing");
    const receipt = await encrypt(stored.key, this.resultAdditionalData(result.id), encodeReceipt(result.receipt));
    const transaction = this.database.transaction("results", "readwrite", { durability: "strict" });
    const completed = transactionComplete(transaction);
    try {
      transaction.objectStore("results").add(receipt, [this.profile, result.id]);
    } catch {
      transaction.abort();
    }
    await completed;
  }

  async confirm(id: string, requireConfirmed: boolean): Promise<void> {
    const transaction = this.database.transaction("results", "readwrite", { durability: "strict" });
    const completed = transactionComplete(transaction);
    const results = transaction.objectStore("results");
    const slot = [this.profile, id];
    const request = results.get(slot);
    request.onsuccess = () => {
      if (request.result === "confirmed") return;
      if (requireConfirmed || !isSnapshot(request.result)) {
        transaction.abort();
        return;
      }
      try {
        results.put("confirmed", slot);
      } catch {
        transaction.abort();
      }
    };
    await completed;
  }

  close(): void {
    this.database.close();
  }
}
