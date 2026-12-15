const databaseName = "sovra-mls";
const storageVersion = 1;
const initializationVectorLength = 12;

interface Snapshot {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

interface StoredSnapshot {
  key: CryptoKey;
  snapshot: Snapshot;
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
    this.additionalData = new TextEncoder().encode(
      JSON.stringify([databaseName, storageVersion, profile]),
    );
  }

  static open(profile: string): Promise<EncryptedSnapshotStore> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(databaseName, storageVersion);
      request.onupgradeneeded = () => {
        request.result.createObjectStore("keys");
        request.result.createObjectStore("snapshots");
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
      typeof snapshot !== "object" ||
      snapshot === null ||
      !("iv" in snapshot) ||
      !(snapshot.iv instanceof Uint8Array) ||
      !(snapshot.iv.buffer instanceof ArrayBuffer) ||
      snapshot.iv.byteLength !== initializationVectorLength ||
      !("ciphertext" in snapshot) ||
      !(snapshot.ciphertext instanceof ArrayBuffer) ||
      snapshot.ciphertext.byteLength < 16
    ) {
      throw new Error("MLS snapshot storage contains an invalid key or snapshot");
    }

    this.hasSnapshot = true;
    return {
      key,
      snapshot: {
        iv: snapshot.iv as Uint8Array<ArrayBuffer>,
        ciphertext: snapshot.ciphertext,
      },
    };
  }

  async load(): Promise<Uint8Array | null> {
    const stored = await this.read();
    if (stored === null) {
      return null;
    }
    const { iv, ciphertext } = stored.snapshot;
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: this.additionalData },
      stored.key,
      ciphertext,
    );
    return new Uint8Array(plaintext);
  }

  async save(bytes: Uint8Array): Promise<void> {
    const stored = await this.read();
    const key = stored?.key ?? await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(initializationVectorLength));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: this.additionalData },
      key,
      new Uint8Array(bytes),
    );

    // The worker holds the profile lock for the lifetime of this store.
    const transaction = this.database.transaction(["keys", "snapshots"], "readwrite", {
      durability: "strict",
    });
    const completed = transactionComplete(transaction);
    if (stored === null) {
      transaction.objectStore("keys").add(key, this.profile);
    }
    transaction.objectStore("snapshots").put({ iv, ciphertext }, this.profile);
    await completed;
    this.hasSnapshot = true;
  }

  close(): void {
    this.database.close();
  }
}
