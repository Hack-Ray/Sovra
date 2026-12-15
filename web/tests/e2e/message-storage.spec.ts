import { expect, test } from "@playwright/test";
import type { LocalMessage, MessagePosition } from "../../src/messages/store";
import { openStore } from "./open-message-store";

const first: LocalMessage = {
  groupId: "first", id: "one", time: 1, senderId: "sender-one", text: "只在本機解密的字串", threadId: "private-thread",
};

test("同時間的大量訊息穩定分頁，搜尋與清除限制在指定群組", async ({ page }) => {
  test.setTimeout(60_000);
  const store = await openStore(page);
  const actual = await store.evaluate(async (store, first) => {
    const messages = Array.from({ length: 10_000 }, (_, i) => ({
      ...first,
      id: String(i).padStart(5, "0"),
      time: Math.floor(i / 4),
      text: i % 73 === 0 ? "尋找這段內容" : first.text,
      threadId: i % 2 === 0 ? first.threadId : null,
    }));
    await store.put([...messages].reverse());
    await store.put([{ ...first, groupId: "other", text: "尋找這段內容" }]);
    await store.markRead("first", { time: 1, id: "00004", threadId: first.threadId });
    await store.markRead("other", { time: 1, id: "one", threadId: null });

    const ids: string[] = [];
    let before: MessagePosition | undefined;
    do {
      const result = await store.page("first", { before, limit: 137 });
      ids.push(...result.messages.map(({ id }) => id));
      before = result.next;
    } while (before && ids.length <= messages.length);
    const matches = await store.page("first", { limit: 2, text: "尋找", threadId: first.threadId });
    const next = await store.page("first", { limit: 2, text: "尋找", threadId: first.threadId, before: matches.next });
    await store.clearGroup("first");
    return {
      ids,
      expected: messages.map(({ id }) => id).reverse(),
      hits: [...matches.messages, ...next.messages].map(({ id }) => id),
      deleted: await store.page("first", { limit: 1 }),
      readDeleted: await store.readPosition("first", first.threadId),
      other: await store.page("other", { limit: 1 }),
      otherRead: await store.readPosition("other", null),
    };
  }, first);
  expect(actual.ids).toEqual(actual.expected);
  expect(actual.hits).toEqual(["09928", "09782", "09636", "09490"]);
  expect(actual.deleted.messages).toEqual([]);
  expect(actual.readDeleted).toBeNull();
  expect(actual.other.messages).toHaveLength(1);
  expect(actual.otherRead).toEqual({ time: 1, id: "one" });
});

test("訊息與討論串資訊在 IndexedDB 內加密，重新開頁仍可讀取與加密匯出", async ({ page }) => {
  const firstTab = await openStore(page);
  await firstTab.evaluate(async (store, first) => {
    await store.put([first]);
    await store.markRead(first.groupId, { threadId: first.threadId, id: first.id, time: first.time });
  }, first);
  const reopened = await openStore(page);
  const stored = await reopened.evaluate(async (store, first) => {
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("sovra-messages-profile:test-profile");
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    function rows(name: string): Promise<unknown[]> {
      return new Promise((resolve, reject) => {
        const request = database.transaction(name).objectStore(name).getAll();
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
    }
    const [messageRows, readRows, keys] = await Promise.all([rows("messages"), rows("reads"), rows("keys")]);
    database.close();
    const backupKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await store.put([{ ...first, groupId: "outside-backup", text: "另一個群組" }]);
    await store.markRead("outside-backup", { threadId: null, id: first.id, time: first.time });
    const backup = await store.exportEncrypted(first.groupId, backupKey);
    const decrypted = await crypto.subtle.decrypt({
      name: "AES-GCM",
      iv: Uint8Array.from(backup.iv),
      additionalData: new TextEncoder().encode(JSON.stringify(["sovra-messages-export", 2, "test-profile", first.groupId])),
    }, backupKey, Uint8Array.from(backup.ciphertext));
    const payload = JSON.parse(new TextDecoder().decode(decrypted));
    const restored = await store.page(first.groupId, { limit: 1 });
    const read = await store.readPosition(first.groupId, first.threadId);
    await store.clear();
    return {
      atRest: JSON.stringify([messageRows, readRows]),
      messageFields: Object.keys(messageRows[0] as object).sort(),
      readFields: Object.keys(readRows[0] as object).sort(),
      nonExtractable: keys.length === 1 && keys[0] instanceof CryptoKey && !keys[0].extractable,
      page: restored,
      read,
      backup: { version: backup.version, payload },
      cleared: await Promise.all([first.groupId, "outside-backup"].map(async (groupId) => ({
        messages: (await store.page(groupId, { limit: 1 })).messages,
        read: await store.readPosition(groupId, groupId === first.groupId ? first.threadId : null),
      }))),
    };
  }, first);
  expect(stored.atRest).not.toContain(first.text);
  expect(stored.atRest).not.toContain(first.senderId);
  expect(stored.atRest).not.toContain(first.threadId);
  expect(stored.messageFields).toEqual(["ciphertext", "groupId", "id", "iv", "time"]);
  expect(stored.readFields).toEqual(["ciphertext", "groupId", "iv"]);
  expect(stored.nonExtractable).toBe(true);
  expect(stored.page.messages).toEqual([first]);
  expect(stored.read).toEqual({ time: 1, id: "one" });
  expect(stored.backup).toEqual({
    version: 2,
    payload: { messages: [first], reads: [{ groupId: first.groupId, positions: [{ threadId: first.threadId, time: 1, id: "one" }] }] },
  });
  expect(stored.cleared).toEqual([{ messages: [], read: null }, { messages: [], read: null }]);
});

test("配額不足顯示提示，交易回復且已存訊息保持可讀", async ({ page }) => {
  const store = await openStore(page);
  const outcome = await store.evaluate(async (store, first) => {
    await store.put([first]);
    const add = IDBObjectStore.prototype.add;
    IDBObjectStore.prototype.add = function (value, key) {
      if (this.name === "messages" && value.id === "quota") {
        const transaction = this.transaction;
        const request = add.call(this, value, key);
        request.addEventListener("success", () => {
          Object.defineProperty(transaction, "error", { value: new DOMException("test quota", "QuotaExceededError") });
          transaction.abort();
        });
        return request;
      }
      return add.call(this, value, key);
    };
    let errorName: string | undefined;
    try {
      await store.put([{ ...first, id: "queued" }, { ...first, id: "quota" }]);
    } catch (error) {
      if (error instanceof Error) errorName = error.name;
    } finally {
      IDBObjectStore.prototype.add = add;
    }
    return { errorName, messages: (await store.page(first.groupId, { limit: 5 })).messages };
  }, first);
  expect(outcome).toEqual({ errorName: "MessageStorageQuotaError", messages: [first] });
  await expect(page.getByRole("alert")).toContainText("本機訊息儲存空間不足");
});

test("舊版未分角色的資料不會自動歸入新角色，清除角色也會保留原資料", async ({ page }) => {
  const store = await openStore(page, "new-profile");
  const marker = await page.evaluate(async () => {
    const legacy = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("sovra-messages", 1);
      request.onupgradeneeded = () => request.result.createObjectStore("messages");
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = legacy.transaction("messages", "readwrite");
        tx.objectStore("messages").put(Uint8Array.of(1, 2, 3), ["first", "one"]);
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error);
      });
      return legacy.name;
    } finally {
      legacy.close();
    }
  });
  expect(await store.evaluate(async (store) => (await store.page("first", { limit: 1 })).messages)).toEqual([]);
  await store.evaluate((store) => store.clear());
  const oldContents = await page.evaluate(async (marker) => {
    const legacy = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(marker);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise<number[]>((resolve, reject) => {
        const request = legacy.transaction("messages").objectStore("messages").get(["first", "one"]);
        request.onsuccess = () => resolve(Array.from(request.result));
        request.onerror = () => reject(request.error);
      });
    } finally {
      legacy.close();
    }
  }, marker);
  expect(oldContents).toEqual([1, 2, 3]);
});
