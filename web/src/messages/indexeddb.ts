import {
  checkPosition, checkQuery, comparePosition, exportData, matchesQuery, messageDatabaseName, messagePage,
  prepareMessageBatch, sameMessage, seal, unseal, validateMessageProfile, type ReadPositions, type SealedRecord,
} from "./record";
import {
  MessageStorageConflictError, MessageStorageQuotaError, type LocalMessage, type LocalReadPosition, type MessagePage,
  type MessagePosition, type MessageQuery, type MessageStore,
} from "./store";

const chronological = "chronological";
const keySlot = "content";
const globalClear = "clear-all";
const groupClear = "clear-group";

type MessageRecord = SealedRecord & Pick<LocalMessage, "groupId" | "id" | "time">;
type MessageContents = Pick<LocalMessage, "senderId" | "text" | "threadId">;
type ReadRecord = SealedRecord & { groupId: string };

function result<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function committed(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error ?? new Error("Message storage transaction aborted"));
  });
}

function readGenerations(transaction: IDBTransaction, slots: IDBValidKey[]): Promise<(string | undefined)[]> {
  const keys = transaction.objectStore("keys");
  return Promise.all(slots.map((slot) => result<string | undefined>(keys.get(slot))));
}

async function verifyGenerations(
  transaction: IDBTransaction, slots: IDBValidKey[], expected: (string | undefined)[],
): Promise<void> {
  const current = await readGenerations(transaction, slots);
  if (current.some((generation, index) => generation !== expected[index])) {
    throw new Error("Local message storage was cleared during the write");
  }
}

function sameRevision(left?: SealedRecord, right?: SealedRecord): boolean {
  if (!left || !right) return left === right;
  return left.iv.byteLength === right.iv.byteLength && left.iv.every((byte, index) => byte === right.iv[index]);
}

function storedKeyIsUsable(key: CryptoKey): boolean {
  return key instanceof CryptoKey && !key.extractable && key.type === "secret" &&
    key.algorithm.name === "AES-GCM" && (key.algorithm as AesKeyAlgorithm).length === 256 &&
    key.usages.includes("encrypt") && key.usages.includes("decrypt");
}

export class IndexedDbMessageStore implements MessageStore {
  private database?: Promise<IDBDatabase>;
  private key?: Promise<CryptoKey>;
  private persistenceRequested = false;

  constructor(private readonly profile: string, private readonly onQuotaExceeded?: () => void) {
    validateMessageProfile(profile);
  }

  private messageScope({ groupId, id, time }: Pick<LocalMessage, "groupId" | "id" | "time">): string {
    return JSON.stringify(["sovra-messages", 2, this.profile, "message", groupId, id, time]);
  }

  private readScope(groupId: string): string {
    return JSON.stringify(["sovra-messages", 2, this.profile, "read", groupId]);
  }

  private async reportQuota<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (error instanceof DOMException && error.name === "QuotaExceededError") {
        this.onQuotaExceeded?.();
        throw new MessageStorageQuotaError();
      }
      throw error;
    }
  }

  private open(): Promise<IDBDatabase> {
    if (this.database) return this.database;
    const request = indexedDB.open(messageDatabaseName(this.profile), 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      db.createObjectStore("messages", { keyPath: ["groupId", "id"] })
        .createIndex(chronological, ["groupId", "time", "id"]);
      db.createObjectStore("reads", { keyPath: "groupId" });
      db.createObjectStore("keys");
    };
    this.database = result(request).then((db) => {
      const reset = () => {
        this.database = undefined;
        this.key = undefined;
      };
      db.onclose = reset;
      db.onversionchange = () => {
        db.close();
        reset();
      };
      return db;
    }).catch((error: unknown) => {
      this.database = undefined;
      throw error;
    });
    return this.database;
  }

  private async transact<T>(
    stores: string[],
    mode: IDBTransactionMode,
    operation: (transaction: IDBTransaction) => T | Promise<T>,
    database?: IDBDatabase,
  ): Promise<T> {
    const db = database ?? await this.open();
    const transaction = mode === "readwrite" ?
      db.transaction(stores, mode, { durability: "strict" }) : db.transaction(stores, mode);
    const done = committed(transaction);
    try {
      const [value] = await Promise.all([operation(transaction), done]);
      return value;
    } catch (error) {
      try { transaction.abort(); } catch { /* A transaction can already be finished. */ }
      await done.catch(() => {});
      throw error;
    }
  }

  private contentKey(): Promise<CryptoKey> {
    this.key ??= this.loadOrCreateKey().catch((error: unknown) => {
      this.key = undefined;
      throw error;
    });
    return this.key;
  }

  private async loadOrCreateKey(): Promise<CryptoKey> {
    const loadKey = (tx: IDBTransaction): Promise<CryptoKey | undefined> =>
      result(tx.objectStore("keys").get(keySlot));
    let key = await this.transact(["keys"], "readonly", loadKey);
    if (key === undefined) {
      const candidate = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      key = await this.transact(["keys", "messages", "reads"], "readwrite", async (tx) => {
        const existing = await loadKey(tx);
        if (existing !== undefined) return existing;
        const [messages, reads] = await Promise.all([
          result(tx.objectStore("messages").count()), result(tx.objectStore("reads").count()),
        ]);
        if (messages || reads) throw new Error("Local message storage key is missing");
        await result(tx.objectStore("keys").add(candidate, keySlot));
        return candidate;
      });
    }
    if (!storedKeyIsUsable(key)) throw new Error("Invalid local message storage key");
    return key;
  }

  private requestPersistence(): void {
    if (this.persistenceRequested) return;
    this.persistenceRequested = true;
    void navigator.storage?.persist?.().catch(() => {});
  }

  async put(messages: readonly LocalMessage[]): Promise<void> {
    const batch = prepareMessageBatch(messages);
    if (!batch.length) return;
    this.requestPersistence();
    await this.reportQuota(async () => {
      const db = await this.open();
      const groups = new Set(batch.map(({ groupId }) => groupId));
      const slots = [globalClear, ...[...groups].map((groupId) => [groupClear, groupId])];
      const generations = await this.transact(["keys"], "readonly", (tx) => readGenerations(tx, slots), db);
      const key = await this.contentKey();
      function readCandidates(tx: IDBTransaction): Promise<(MessageRecord | undefined)[]> {
        const store = tx.objectStore("messages");
        return Promise.all(batch.map(({ groupId, id }) => result<MessageRecord | undefined>(store.get([groupId, id]))));
      }

      for (;;) {
        const existing = await this.transact(["messages"], "readonly", readCandidates, db);
        const records = await Promise.all(batch.map(async (message, index) => {
          const previous = existing[index];
          if (previous) {
            if (!sameMessage(message, await this.decodeMessage(key, previous))) {
              throw new MessageStorageConflictError();
            }
            return null;
          }
          const { groupId, id, time, senderId, text, threadId } = message;
          const encrypted = await seal(key, this.messageScope(message), { senderId, text, threadId });
          return { groupId, id, time, ...encrypted };
        }));

        const saved = await this.transact(["messages", "keys"], "readwrite", async (tx) => {
          await verifyGenerations(tx, slots, generations);
          const current = await readCandidates(tx);
          if (current.some((record, index) => !sameRevision(record, existing[index]))) return false;
          const store = tx.objectStore("messages");
          for (const record of records) {
            if (record) store.add(record);
          }
          return true;
        }, db);
        if (saved) return;
      }
    });
  }

  private async decodeMessage(key: CryptoKey, record: MessageRecord): Promise<LocalMessage> {
    const { groupId, id, time } = record;
    const content = await unseal<MessageContents>(key, this.messageScope(record), record);
    return { groupId, id, time, ...content };
  }

  private readBatch(groupId: string, limit: number, before?: MessagePosition): Promise<MessageRecord[]> {
    const upper = before ? [groupId, before.time, before.id] : [groupId, Infinity];
    const range = IDBKeyRange.bound([groupId, -Infinity], upper, false, Boolean(before));
    return this.transact(["messages"], "readonly", (tx) => new Promise((resolve, reject) => {
      const records: MessageRecord[] = [];
      const request = tx.objectStore("messages").index(chronological).openCursor(range, "prev");
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) {
          resolve(records);
          return;
        }
        records.push(cursor.value as MessageRecord);
        if (records.length === limit) resolve(records);
        else cursor.continue();
      };
    }));
  }

  async page(groupId: string, query: MessageQuery): Promise<MessagePage> {
    checkQuery(query);
    const messages: LocalMessage[] = [];
    let before = query.before;
    const batchSize = query.text || query.threadId !== undefined ? 128 : Math.min(query.limit + 1, 128);
    while (messages.length <= query.limit) {
      const batch = await this.readBatch(groupId, batchSize, before);
      if (!batch.length) break;
      const key = await this.contentKey();
      const decoded = await Promise.all(batch.map((record) => this.decodeMessage(key, record)));
      for (const message of decoded) {
        if (matchesQuery(message, query)) messages.push(message);
      }
      if (batch.length < batchSize) break;
      before = batch[batch.length - 1];
    }
    return messagePage(messages, query.limit);
  }

  async readPosition(groupId: string, threadId: string | null): Promise<MessagePosition | null> {
    const record = await this.transact(["reads"], "readonly", (tx): Promise<ReadRecord | undefined> =>
      result(tx.objectStore("reads").get(groupId)));
    if (!record) return null;
    const key = await this.contentKey();
    const positions = await unseal<LocalReadPosition[]>(key, this.readScope(groupId), record);
    const position = positions.find((entry) => entry.threadId === threadId);
    return position ? { time: position.time, id: position.id } : null;
  }

  async markRead(groupId: string, position: LocalReadPosition): Promise<void> {
    const update = { ...position };
    checkPosition(update);
    this.requestPersistence();
    await this.reportQuota(async () => {
      const db = await this.open();
      const slots = [globalClear, [groupClear, groupId]];
      const generations = await this.transact(["keys"], "readonly", (tx) => readGenerations(tx, slots), db);
      const key = await this.contentKey();
      const load = (tx: IDBTransaction): Promise<ReadRecord | undefined> => result(tx.objectStore("reads").get(groupId));
      for (;;) {
        const previous = await this.transact(["reads"], "readonly", load, db);
        const positions = previous ? await unseal<LocalReadPosition[]>(key, this.readScope(groupId), previous) : [];
        const index = positions.findIndex((entry) => entry.threadId === update.threadId);
        if (index === -1) positions.push(update);
        else if (comparePosition(positions[index], update) < 0) positions[index] = update;
        else return;
        const record = { groupId, ...await seal(key, this.readScope(groupId), positions) };
        const saved = await this.transact(["reads", "keys"], "readwrite", async (tx) => {
          await verifyGenerations(tx, slots, generations);
          if (!sameRevision(previous, await load(tx))) return false;
          await result(tx.objectStore("reads").put(record));
          return true;
        }, db);
        if (saved) return;
      }
    });
  }

  async clearGroup(groupId: string): Promise<void> {
    await this.transact(["messages", "reads", "keys"], "readwrite", (tx) => {
      tx.objectStore("messages").delete(IDBKeyRange.bound([groupId], [groupId, []]));
      tx.objectStore("reads").delete(groupId);
      tx.objectStore("keys").put(crypto.randomUUID(), [groupClear, groupId]);
    });
  }

  async clear(): Promise<void> {
    await this.transact(["messages", "reads", "keys"], "readwrite", (tx) => {
      const keys = tx.objectStore("keys");
      keys.delete(IDBKeyRange.bound([groupClear], [groupClear, []]));
      tx.objectStore("messages").clear();
      tx.objectStore("reads").clear();
      keys.put(crypto.randomUUID(), globalClear);
    });
  }

  async exportEncrypted(groupId: string, backupKey: CryptoKey) {
    const range = IDBKeyRange.bound([groupId], [groupId, []]);
    const [records, read] = await this.transact(["messages", "reads"], "readonly", (tx) => Promise.all([
      result<MessageRecord[]>(tx.objectStore("messages").getAll(range)),
      result<ReadRecord | undefined>(tx.objectStore("reads").get(groupId)),
    ]));
    if (!records.length && !read) return exportData(backupKey, this.profile, groupId, [], []);
    const key = await this.contentKey();
    const [messages, reads] = await Promise.all([
      Promise.all(records.map((record) => this.decodeMessage(key, record))),
      read ? unseal<LocalReadPosition[]>(key, this.readScope(groupId), read) : undefined,
    ]);
    const positions: ReadPositions[] = reads ? [{ groupId, positions: reads }] : [];
    return exportData(backupKey, this.profile, groupId, messages, positions);
  }
}
