import { expect, test } from "@playwright/test";
import type { LocalMessage } from "../../src/messages/store";
import { openStore } from "./open-message-store";

const first: LocalMessage = { groupId: "group", id: "first", time: 1, senderId: "sender-one", text: "第一則訊息", threadId: "first-thread" };
const second: LocalMessage = { groupId: "group", id: "second", time: 2, senderId: "sender-two", text: "第二則訊息", threadId: "second-thread" };

test("兩個分頁同時初次寫入共用一把金鑰，並保留各討論串最新的已讀位置", async ({ page, context }) => {
  const otherPage = await context.newPage();
  const [left, right] = await Promise.all([openStore(page), openStore(otherPage)]);
  await Promise.all([
    left.evaluate((store, message) => store.put([message]), first),
    right.evaluate((store, message) => store.put([message]), second),
  ]);
  await Promise.all([
    left.evaluate((store) => store.markRead("group", { id: "first", time: 1, threadId: "first-thread" })),
    right.evaluate((store) => store.markRead("group", { id: "second", time: 2, threadId: "second-thread" })),
  ]);
  await left.evaluate((store) => store.markRead("group", { id: "older", time: 0, threadId: "second-thread" }));
  await otherPage.close();
  const reopened = await openStore(page);
  const state = await reopened.evaluate(async (store) => ({
    messages: (await store.page("group", { limit: 3 })).messages,
    positions: await Promise.all([
      store.readPosition("group", "first-thread"),
      store.readPosition("group", "second-thread"),
    ]),
  }));
  expect(state).toEqual({
    messages: [second, first],
    positions: [{ id: "first", time: 1 }, { id: "second", time: 2 }],
  });
  const keys = await page.evaluate(async () => {
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("sovra-messages-profile:test-profile");
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise<number>((resolve, reject) => {
        const request = database.transaction("keys").objectStore("keys").count();
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
    } finally {
      database.close();
    }
  });
  expect(keys).toBe(1);
});

test("本機儲存異常改動訊息時間後，讀取會拒絕該筆資料", async ({ page }) => {
  const store = await openStore(page);
  await store.evaluate((store, message) => store.put([message]), first);
  await page.evaluate(async ({ groupId, id }) => {
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("sovra-messages-profile:test-profile");
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = database.transaction("messages", "readwrite");
        const records = tx.objectStore("messages");
        const request = records.get([groupId, id]);
        request.onsuccess = () => records.put({ ...request.result, time: 3 });
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      database.close();
    }
  }, first);

  await expect(store.evaluate((store) => store.page("group", { limit: 1 }))).rejects.toThrow();
});

for (const all of [false, true]) {
  test(`清除${all ? "全部" : "單一群組"}時，較早開始的寫入不能恢復已清除的內容`, async ({ page, context }) => {
    const otherPage = await context.newPage();
    const [older, clearing] = await Promise.all([openStore(page), openStore(otherPage)]);
    await older.evaluate((store, message) => store.put([message]), first);
    const paused = await page.evaluateHandle(() => {
      const original = SubtleCrypto.prototype.encrypt;
      let entered!: () => void;
      let resume!: () => void;
      let encryptions = 0;
      const waiting = new Promise<void>((resolve) => { entered = resolve; });
      const released = new Promise<void>((resolve) => { resume = resolve; });
      SubtleCrypto.prototype.encrypt = async function (algorithm, key, data) {
        if (++encryptions === 2) entered();
        await released;
        return original.call(this, algorithm, key, data);
      };
      return {
        waiting,
        release() {
          SubtleCrypto.prototype.encrypt = original;
          resume();
        },
      };
    });
    const pending = older.evaluate((store, message) => store.put([message]), second)
      .then(() => "saved", () => "rejected");
    const pendingRead = older.evaluate((store, message) => store.markRead(message.groupId, message), second)
      .then(() => "saved", () => "rejected");
    try {
      await paused.evaluate(({ waiting }) => waiting);
      await clearing.evaluate((store, all) => all ? store.clear() : store.clearGroup("group"), all);
    } finally {
      await paused.evaluate(({ release }) => release());
    }
    expect(await Promise.all([pending, pendingRead])).toEqual(["rejected", "rejected"]);
    expect((await clearing.evaluate((store) => store.page("group", { limit: 10 }))).messages).toEqual([]);
    expect(await clearing.evaluate((store) => store.readPosition("group", "second-thread"))).toBeNull();
    await clearing.evaluate((store, message) => store.put([message]), first);
    expect((await clearing.evaluate((store) => store.page("group", { limit: 10 }))).messages).toEqual([first]);
  });
}

test("同群組的角色各自讀取、匯出與清除本機訊息及已讀位置", async ({ page, context }) => {
  const home = await openStore(page, "home");
  const work = await openStore(await context.newPage(), "work");
  const other = { ...first, senderId: second.senderId, text: second.text, time: 2 };
  await home.evaluate((store, message) => store.put([message]), first);
  await work.evaluate((store, message) => store.put([message]), other);
  await home.evaluate((store, { groupId, id, time, threadId }) => store.markRead(groupId, { id, time, threadId }), first);
  await work.evaluate((store, { groupId, id, time, threadId }) => store.markRead(groupId, { id, time, threadId }), other);

  const exported = await home.evaluate(async (store, { groupId }) => {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const backup = await store.exportEncrypted(groupId, key);
    const decode = (profile: string) => crypto.subtle.decrypt({
      name: "AES-GCM", iv: Uint8Array.from(backup.iv),
      additionalData: new TextEncoder().encode(JSON.stringify(["sovra-messages-export", 2, profile, groupId])),
    }, key, Uint8Array.from(backup.ciphertext));
    const data = JSON.parse(new TextDecoder().decode(await decode("home")));
    const wrongRoleRejected = await decode("work").then(() => false, () => true);
    return { data, wrongRoleRejected };
  }, first);
  expect(exported.data.messages).toEqual([first]);
  expect(exported.data.reads).toEqual([{
    groupId: first.groupId, positions: [{ id: first.id, time: first.time, threadId: first.threadId }],
  }]);
  expect(exported.wrongRoleRejected).toBe(true);

  const read = (store: typeof home) => store.evaluate(async (store, first) => ({
    messages: (await store.page(first.groupId, { limit: 10 })).messages,
    position: await store.readPosition(first.groupId, first.threadId),
  }), first);
  expect(await read(home)).toEqual({ messages: [first], position: { id: first.id, time: 1 } });
  expect(await read(work)).toEqual({ messages: [other], position: { id: first.id, time: 2 } });
  await home.evaluate((store) => store.clear());
  expect(await read(home)).toEqual({ messages: [], position: null });
  expect(await read(work)).toEqual({ messages: [other], position: { id: first.id, time: 2 } });
});

test("跨分頁相同重送只保留一筆，訊息 ID 衝突不覆寫也不部分寫入", async ({ page, context }) => {
  const [left, right] = await Promise.all([openStore(page), openStore(await context.newPage())]);
  await Promise.all([
    left.evaluate((store, same) => store.put([same, same]), first),
    right.evaluate((store, same) => store.put([same]), first),
  ]);
  const conflict = await right.evaluate(async (store, { first, second }) => {
    try {
      await store.put([second, { ...first, senderId: second.senderId }]);
      return null;
    } catch (error) {
      return error instanceof Error ? { name: error.name, message: error.message } : null;
    }
  }, { first, second });
  expect(conflict).toEqual({
    name: "MessageStorageConflictError", message: "Message ID already belongs to a different message",
  });
  expect(await left.evaluate(async (store) => (await store.page("group", { limit: 10 })).messages)).toEqual([first]);

  const sent = { ...second, id: "race" };
  const alternate = { ...sent, senderId: first.senderId };
  const race = await Promise.allSettled([
    left.evaluate((store, message) => store.put([message]), sent),
    right.evaluate((store, message) => store.put([message]), alternate),
  ]);
  expect(race.filter((result) => result.status === "fulfilled")).toHaveLength(1);
  expect(race.filter((result) => result.status === "rejected")).toHaveLength(1);
  const winner = race[0].status === "fulfilled" ? sent : alternate;
  expect(await right.evaluate(async (store) => (await store.page("group", { limit: 10 })).messages)).toEqual([winner, first]);
});
