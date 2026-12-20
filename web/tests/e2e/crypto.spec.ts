import { readdir } from "node:fs/promises";
import { expect, test, type Browser, type BrowserContext, type BrowserContextOptions, type JSHandle, type Page } from "@playwright/test";
import type { CryptoPort } from "../../src/crypto/port";
import type { MessageDelivery } from "../../src/messages/browser";

test.use({ serviceWorkers: "block" });

type Tab = { page: Page; port: JSHandle<CryptoPort> };

async function openPort(page: Page, profile: string): Promise<Tab> {
  await page.goto("/");
  const files = await readdir(new URL("../../dist/assets/", import.meta.url));
  const entry = files.find((file) => /^crypto-port-[^/]+\.js$/.test(file));
  if (!entry) throw new Error("Missing built crypto port");
  const port = await page.evaluateHandle(async ({ entry, profile }) => {
    const { openCryptoPort } = await import(`/assets/${entry}`);
    return openCryptoPort(profile) as CryptoPort;
  }, { entry, profile });
  return { page, port };
}

function encrypt(tab: Tab, text: string) {
  return tab.port.evaluate(async (port, text) =>
    Array.from(await port.encrypt(crypto.randomUUID(), new TextEncoder().encode(text))), text);
}

function decrypt(tab: Tab, packet: number[]) {
  return tab.port.evaluate(async (port, input) =>
    new TextDecoder().decode(await port.decrypt(crypto.randomUUID(), Uint8Array.from(input))), packet);
}

async function connectPair(aliceContext: BrowserContext, bobContext: BrowserContext) {
  const alice = await openPort(await aliceContext.newPage(), "alice");
  const bob = await openPort(await bobContext.newPage(), "bob");
  const keyPackage = await bob.port.evaluate(async (port) => Array.from(await port.keyPackage(crypto.randomUUID())));
  const proposal = await alice.port.evaluate(async (port, input) =>
    Array.from(await port.createGroup(crypto.randomUUID(), Uint8Array.from(input))), keyPackage);
  await expect(encrypt(alice, "尚未確認")).rejects.toThrow();
  const welcome = await alice.port.evaluate(async (port, proposal) =>
    Array.from(await port.applyCommit(crypto.randomUUID(), Uint8Array.from(proposal))), proposal);
  expect(welcome.length).toBeGreaterThan(0);
  await bob.port.evaluate((port, input) => port.join(crypto.randomUUID(), Uint8Array.from(input)), welcome);
  return { alice, bob };
}

async function withPair(
  browser: Browser,
  options: BrowserContextOptions,
  run: (pair: Awaited<ReturnType<typeof connectPair>>, aliceContext: BrowserContext) => Promise<void>,
) {
  const aliceContext = await browser.newContext(options);
  const bobContext = await browser.newContext(options);
  try {
    await run(await connectPair(aliceContext, bobContext), aliceContext);
  } finally {
    await Promise.all([aliceContext.close(), bobContext.close()]);
  }
}

test("兩台裝置建立群組，雙向收送並套用接受的 commit", async ({ browser, baseURL, viewport, isMobile, hasTouch }) => {
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }) => {
    expect(await decrypt(bob, await encrypt(alice, "甲送出的訊息"))).toBe("甲送出的訊息");
    expect(await decrypt(alice, await encrypt(bob, "乙送出的訊息"))).toBe("乙送出的訊息");
    const proposal = await alice.port.evaluate(async (port) => Array.from(await port.createCommit(crypto.randomUUID())));
    await alice.port.evaluate((port, input) => port.applyCommit(crypto.randomUUID(), Uint8Array.from(input)), proposal);
    await bob.port.evaluate((port, input) => port.applyCommit(crypto.randomUUID(), Uint8Array.from(input)), proposal);
    expect(await decrypt(alice, await encrypt(bob, "下一個 epoch"))).toBe("下一個 epoch");
  });
});

test("同一裝置兩個分頁同時送出，原持有者關閉後能交接", async ({ browser, baseURL, viewport, isMobile, hasTouch }) => {
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }, aliceContext) => {
    const follower = await openPort(await aliceContext.newPage(), "alice");
    const [first, second] = await Promise.all([encrypt(alice, "第一個分頁"), encrypt(follower, "第二個分頁")]);
    expect(await decrypt(bob, first)).toBe("第一個分頁");
    expect(await decrypt(bob, second)).toBe("第二個分頁");
    const lockState = () => follower.page.evaluate(async () => {
      const { held, pending } = await navigator.locks.query();
      return {
        owner: held?.find((lock) => lock.name === "sovra-mls:alice")?.clientId,
        next: pending?.find((lock) => lock.name === "sovra-mls:alice")?.clientId,
      };
    });
    const { owner, next } = await lockState();
    expect(owner).toBeTruthy();
    expect(next).toBeTruthy();
    expect(next).not.toBe(owner);
    await alice.page.close();
    await expect.poll(lockState).toEqual({ owner: next, next: undefined });
    expect(await decrypt(bob, await encrypt(follower, "交接後送出"))).toBe("交接後送出");
  });
});

test("重載後仍能收件，IndexedDB 保留加密快照與不可匯出金鑰", async ({ browser, baseURL, viewport, isMobile, hasTouch }) => {
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }) => {
    expect(await decrypt(alice, await encrypt(bob, "重載前"))).toBe("重載前");
    const reloaded = await openPort(alice.page, "alice");
    expect(await decrypt(reloaded, await encrypt(bob, "重載後"))).toBe("重載後");

    const stored = await alice.page.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open("sovra-mls");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      const get = (store: string) => new Promise((resolve, reject) => {
        const request = db.transaction(store).objectStore(store).get("alice");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        const key = await get("keys") as CryptoKey;
        const snapshot = await get("snapshots") as { iv: Uint8Array; ciphertext: ArrayBuffer };
        return {
          nonExtractable: key instanceof CryptoKey && !key.extractable && key.algorithm.name === "AES-GCM",
          ciphertext: snapshot.ciphertext instanceof ArrayBuffer && snapshot.ciphertext.byteLength > 16,
          ivSize: snapshot.iv.byteLength,
          fields: Object.keys(snapshot).sort(),
          globals: Object.keys(window).filter((name) =>
            ["Device", "mlsDevice", "storageKey", "mlsSnapshot"].includes(name)),
        };
      } finally {
        db.close();
      }
    });

    expect(stored).toEqual({
      nonExtractable: true, ciphertext: true, ivSize: 12,
      fields: ["ciphertext", "iv"], globals: [],
    });
  });
});

async function dropCommittedReply(context: BrowserContext, operationId: string) {
  await context.route(/\/assets\/crypto\.worker-[^/]+\.js$/, async (route) => {
    const response = await route.fetch();
    const instrument = `
      const faultId = ${JSON.stringify(operationId)};
      const repliesToDrop = new Set();
      const deliver = globalThis.postMessage.bind(globalThis);
      globalThis.addEventListener("message", ({ data }) => {
        if (data?.operation?.operationId === faultId && data.operation.name === "execute") {
          repliesToDrop.add(data.id);
        }
      });
      globalThis.postMessage = (reply) => {
        if (repliesToDrop.delete(reply.id) && reply.ok) {
          const signal = new BroadcastChannel("crypto-test-commit");
          signal.postMessage(faultId);
          signal.close();
          return;
        }
        deliver(reply);
      };
    `;
    await route.fulfill({ response, body: instrument + await response.text() });
  }, { times: 1 });
}

function committedSignal(page: Page) {
  return page.evaluateHandle(() => {
    const channel = new BroadcastChannel("crypto-test-commit");
    const result = new Promise<string>((resolve) => {
      channel.onmessage = ({ data }) => { channel.close(); resolve(data); };
    });
    return { result };
  });
}

async function openAfterHandoff(context: BrowserContext, profile: string, owner: Page) {
  const follower = await openPort(await context.newPage(), profile);
  const locks = () => follower.page.evaluate(async (profile) => {
    const { held, pending } = await navigator.locks.query();
    return {
      held: held?.find((lock) => lock.name === profile)?.clientId,
      pending: pending?.find((lock) => lock.name === profile)?.clientId,
    };
  }, `sovra-mls:${profile}`);
  await expect.poll(async () => Boolean((await locks()).pending)).toBe(true);
  const { pending } = await locks();
  await owner.close();
  await expect.poll(locks).toEqual({ held: pending, pending: undefined });
  return follower;
}

test("持有分頁在解密快照提交後關閉，其他分頁可重取並先持久化明文", async ({
  browser, context, baseURL, viewport, isMobile, hasTouch,
}) => {
  const operationId = "incoming-message";
  const peer = await browser.newContext({ baseURL, viewport, isMobile, hasTouch });
  try {
    await dropCommittedReply(context, operationId);
    const { alice, bob } = await connectPair(context, peer);
    const signal = await committedSignal(alice.page);
    const packet = await encrypt(bob, "已提交但未回覆");
    const request = alice.port.evaluate((port, { operationId, packet }) =>
      port.decrypt(operationId, Uint8Array.from(packet)), { operationId, packet }).catch(() => undefined);
    expect(await signal.evaluate(({ result }) => result)).toBe(operationId);
    const follower = await openAfterHandoff(context, "alice", alice.page);
    await request;
    const outcome = await follower.port.evaluate(async (port, { operationId, packet }) => {
      const first = await port.recover(operationId);
      const retry = await port.decrypt(operationId, Uint8Array.from(packet));
      const rejects = async (work: () => Promise<unknown>) => {
        try { await work(); return false; } catch { return true; }
      };
      const conflicting = await rejects(() => port.decrypt(operationId, Uint8Array.of(1)));
      const missingReceipt = await rejects(() => port.confirm("missing-receipt"));
      const requiresPersistence = await rejects(() => port.confirm(operationId));
      const failedPersistence = await rejects(() => port.confirm(operationId, async () => { throw new Error("test disk"); }));
      const afterFailure = await port.recover(operationId);
      return {
        kind: first?.operation,
        recovered: new TextDecoder().decode(first?.bytes),
        retried: new TextDecoder().decode(retry),
        stillPending: afterFailure !== null,
        conflicting, missingReceipt, requiresPersistence, failedPersistence,
      };
    }, { operationId, packet });
    expect(outcome).toEqual({
      kind: "decrypt", recovered: "已提交但未回覆", retried: "已提交但未回覆",
      conflicting: true, missingReceipt: true, requiresPersistence: true, failedPersistence: true, stillPending: true,
    });

    const rawResult = () => follower.page.evaluate(async (operationId) => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open("sovra-mls");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        return await new Promise<Record<string, unknown>>((resolve, reject) => {
          const request = db.transaction("results").objectStore("results").get(["alice", operationId]);
          request.onsuccess = () => {
            const record = request.result;
            resolve({ fields: Object.keys(record).sort(), encrypted: record.ciphertext instanceof ArrayBuffer });
          };
          request.onerror = () => reject(request.error);
        });
      } finally { db.close(); }
    }, operationId);
    expect(await rawResult()).toMatchObject({ encrypted: true });
    const entry = await messageStorageEntry();
    const saved = await follower.port.evaluate(async (port, { operationId, entry }) => {
      const { openMessageStore } = await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const store = openMessageStore("crypto-recovery-profile");
      await port.confirm(operationId, async (plaintext) => {
        await store.put([{
          groupId: "crypto-recovery", id: operationId, time: 1, threadId: null, senderId: "test-sender",
          text: new TextDecoder().decode(plaintext),
        }]);
      });
      await port.confirm(operationId);
      return { result: await port.recover(operationId), page: await store.page("crypto-recovery", { limit: 1 }) };
    }, { operationId, entry });
    expect(saved.result).toBeNull();
    expect(saved.page.messages[0].text).toBe("已提交但未回覆");
    expect(await rawResult()).toMatchObject({ encrypted: false });
    await expect(follower.port.evaluate((port, { operationId, packet }) =>
      port.decrypt(operationId, Uint8Array.from(packet)), { operationId, packet })).rejects.toThrow();
    expect(await decrypt(follower, await encrypt(bob, "下一則仍可解密"))).toBe("下一則仍可解密");
  } finally { await peer.close(); }
});

async function messageStorageEntry(): Promise<string> {
  const assets = await readdir(new URL("../../dist/assets/", import.meta.url));
  const entry = assets.find((file) => /^message-storage-[^/]+\.js$/.test(file));
  if (!entry) throw new Error("Missing built message storage");
  return entry;
}

function encryptTextMessage(tab: Tab, entry: string, text: string, time: number, threadId: string | null = null) {
  return tab.port.evaluate(async (port, { entry, text, time, threadId }) => {
    const { encodeTextMessage } =
      await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
    return Array.from(await port.encrypt(crypto.randomUUID(), encodeTextMessage({ text, time, threadId })));
  }, { entry, text, time, threadId });
}

test("同一訊息 ID 的衝突另存並顯示提示，後續遞送仍能確認", async ({
  browser, baseURL, viewport, isMobile, hasTouch,
}) => {
  const entry = await messageStorageEntry();
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }) => {
    const original = await encryptTextMessage(bob, entry, "原始訊息", 1);
    const duplicate = await encryptTextMessage(bob, entry, "\uFEFF同 ID 的另一則訊息", 2);
    const following = await encryptTextMessage(bob, entry, "後續訊息", 3);
    const groupId = "receive-conflicts";
    const profile = "conflict-receiver";
    const received = await alice.port.evaluate(async (port, { entry, original, duplicate, following, groupId, profile }) => {
      const { openMessageStore, receiveMessage, receiveOperationId } =
        await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const store = openMessageStore(profile);
      const delivery = (seq: bigint, packet: number[], id: string) => ({
        seq, ciphertext: Uint8Array.from(packet), id, groupId, senderId: "device-receive-conflicts", epochBound: 1n,
      });
      const conflict = delivery(2n, duplicate, "same");
      const next = delivery(3n, following, "next");
      const first = await receiveMessage(port, store, delivery(1n, original, "same"));
      const conflictOperationId = await receiveOperationId(conflict);
      await port.decryptReceived(conflictOperationId, conflict.ciphertext, conflict.epochBound);
      const { id, groupId: conflictGroup, senderId } = conflict;
      let originalFlowRejected = false;
      try {
        await port.confirmReceived(conflictOperationId, async () => {
          await store.put([{ id, groupId: conflictGroup, time: 2, threadId: null, senderId, text: "同 ID 的另一則訊息" }]);
        });
      } catch {
        originalFlowRejected = true;
      }
      const originalFlowPending = (await port.recover(conflictOperationId)) !== null && !(await port.isConfirmed(conflictOperationId));
      const outcomes = [
        first,
        await receiveMessage(port, store, conflict),
        await receiveMessage(port, store, conflict),
        await receiveMessage(port, store, next),
      ];
      const confirmed = await Promise.all([
        port.isConfirmed(conflictOperationId), port.isConfirmed(await receiveOperationId(next)),
      ]);
      return { originalFlowRejected, originalFlowPending, outcomes, confirmed };
    }, { entry, original, duplicate, following, groupId, profile });
    expect(received).toEqual({
      originalFlowRejected: true,
      originalFlowPending: true,
      outcomes: ["stored", "conflict", "already-confirmed", "stored"],
      confirmed: [true, true],
    });
    await expect(alice.page.getByRole("alert")).toContainText("有訊息使用了重複的 ID");

    await alice.page.reload();
    const stored = await alice.page.evaluate(async ({ entry, groupId, profile }) => {
      const { openMessageStore } =
        await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const store = openMessageStore(profile);
      const { messages } = await store.page(groupId, { limit: 10 });
      const conflicts = await store.conflicts(groupId);
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open(`sovra-messages-profile:${profile}`);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        const rows = await new Promise<unknown[]>((resolve, reject) => {
          const request = db.transaction("conflicts").objectStore("conflicts").getAll();
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        });
        return {
          messages: messages.map(({ id, text }) => ({ id, text })),
          conflicts: conflicts.map(({ message: { id, text } }) => ({ id, text })),
          atRest: JSON.stringify(rows),
        };
      } finally {
        db.close();
      }
    }, { entry, groupId, profile });
    expect(stored.messages).toEqual([{ id: "next", text: "後續訊息" }, { id: "same", text: "原始訊息" }]);
    expect(stored.conflicts).toEqual([{ id: "same", text: "\uFEFF同 ID 的另一則訊息" }]);
    expect(stored.atRest).not.toContain("同 ID 的另一則訊息");
    expect(stored.atRest).not.toContain("device-receive-conflicts");
  });
});

test("衝突紀錄寫入遇到配額不足時不確認，恢復空間後可重試", async ({
  browser, baseURL, viewport, isMobile, hasTouch,
}) => {
  const entry = await messageStorageEntry();
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }) => {
    const packet = await encryptTextMessage(bob, entry, "待重試的衝突訊息", 2);
    const saved = await alice.port.evaluate(async (port, { entry, packet }) => {
      const { openMessageStore, receiveMessage, receiveOperationId } =
        await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const groupId = "receive-conflict-quota";
      const store = openMessageStore("conflict-quota");
      const id = "same";
      const senderId = "device-conflict-quota";
      const delivery = {
        id, groupId, senderId, seq: 2n, ciphertext: Uint8Array.from(packet), epochBound: 1n,
      };
      await store.put([{ id, groupId, senderId, threadId: null, time: 1, text: "先前儲存的訊息" }]);
      const operationId = await receiveOperationId(delivery);
      const add = IDBObjectStore.prototype.add;
      let faultInjected = false;
      IDBObjectStore.prototype.add = function (value, key) {
        const request = add.call(this, value, key);
        if (this.name === "conflicts") {
          const transaction = this.transaction;
          request.addEventListener("success", () => {
            faultInjected = true;
            Object.defineProperty(transaction, "error", { value: new DOMException("test quota", "QuotaExceededError") });
            transaction.abort();
          });
        }
        return request;
      };
      let rejected = false;
      try {
        await receiveMessage(port, store, delivery);
      } catch {
        rejected = true;
      } finally {
        IDBObjectStore.prototype.add = add;
      }
      const pending = (await port.recover(operationId)) !== null;
      const beforeRetry = await store.conflicts(groupId);
      let persistedBeforeInterruption = false;
      const interruptedPort: CryptoPort = {
        ...port,
        confirmReceived(id, persistDecryption) {
          return port.confirmReceived(id, async (decryption) => {
            await persistDecryption(decryption);
            persistedBeforeInterruption = true;
            throw new Error("test interruption after storing the conflict");
          });
        },
      };
      let interrupted = false;
      try {
        await receiveMessage(interruptedPort, store, delivery);
      } catch {
        interrupted = true;
      }
      const afterInterruption = {
        interrupted, persistedBeforeInterruption,
        pending: (await port.recover(operationId)) !== null,
        count: (await store.conflicts(groupId)).length,
      };
      const retried = await receiveMessage(port, store, delivery);
      return {
        faultInjected, rejected, retried, beforeRetry: beforeRetry.length,
        pending,
        confirmed: await port.isConfirmed(operationId),
        afterInterruption,
        conflicts: (await store.conflicts(groupId)).map(({ message }) => message.text),
      };
    }, { entry, packet });
    expect(saved).toEqual({
      faultInjected: true, rejected: true, pending: true, beforeRetry: 0, retried: "conflict", confirmed: true,
      afterInterruption: { interrupted: true, persistedBeforeInterruption: true, pending: true, count: 1 },
      conflicts: ["待重試的衝突訊息"],
    });
  });
});

test("格式不符和永久無法解密的遞送先加密留存，再確認並繼續收件", async ({
  browser, baseURL, viewport, isMobile, hasTouch,
}) => {
  const entry = await messageStorageEntry();
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }) => {
    const late = await encryptTextMessage(bob, entry, "延遲送達", 1);
    const commit = await alice.port.evaluate(async (port) => Array.from(await port.createCommit(crypto.randomUUID())));
    for (const tab of [alice, bob]) {
      await tab.port.evaluate((port, bytes) => port.applyCommit(crypto.randomUUID(), Uint8Array.from(bytes)), commit);
    }
    const unsupported = JSON.stringify({ version: 99, text: "待保留的不支援格式" });
    const invalidUtf8 = [0xff, 0xfe, 0x00];
    const malformed = await bob.port.evaluate(async (port, bytes) =>
      Array.from(await port.encrypt(crypto.randomUUID(), Uint8Array.from(bytes))), invalidUtf8);
    const unsupportedVersion = await encrypt(bob, unsupported);
    const truncated = [0];
    const damaged = await encryptTextMessage(bob, entry, "驗證失敗", 2);
    damaged[damaged.length - 1] ^= 1;
    const own = await encryptTextMessage(alice, entry, "自己的遞送", 3);
    const expected = { text: "下一筆合法訊息", time: 1741796257000, threadId: "encrypted-thread" };
    const valid = await encryptTextMessage(bob, entry, expected.text, expected.time, expected.threadId);
    const result = await alice.port.evaluate(async (port, { entry, packets, payloads }) => {
      const { openMessageStore, receiveMessage, receiveOperationId } =
        await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const profile = "receive-unreadable";
      const groupId = "receive-unreadable-group";
      const store = openMessageStore(profile);
      const frames = packets.map((bytes, index): Required<MessageDelivery> => ({
        groupId, id: String(index + 1), seq: BigInt(index + 1), senderId: "peer", ciphertext: Uint8Array.from(bytes),
        epochBound: 2n,
      }));
      const last = frames[frames.length - 1];
      const extraMetadata = { ...last, threadId: "outer-thread", time: 999 };
      const outcomes = [];
      for (const frame of frames.slice(0, -1)) outcomes.push(await receiveMessage(port, store, frame));
      outcomes.push(await receiveMessage(port, store, extraMetadata));
      const operationIds = await Promise.all(frames.map(receiveOperationId));
      const confirmed = await Promise.all(operationIds.map((operationId) => port.isConfirmed(operationId)));
      const records = await store.unreadable(groupId);
      const archive = operationIds.slice(0, -1).map((id, index) => {
        const record = records.find((entry) => entry.operationId === id);
        if (!record) return false;
        const expected = index < 2 ? payloads[index] : packets[index];
        return record.reason === (index < 2 ? "format" : "mls") && record.bytes.length === expected.length &&
          record.bytes.every((byte, i) => byte === expected[i]);
      });
      const replay = await receiveMessage(port, store, frames[0]);
      const reopened = openMessageStore(profile);
      const raw = await new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open(`sovra-messages-profile:${profile}`);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        const stored = await new Promise<{ ciphertext: ArrayBuffer }[]>((resolve, reject) => {
          const request = raw.transaction("conflicts").objectStore("conflicts").getAll();
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        });
        return {
          outcomes, confirmed, replay, archive, rawStored: JSON.stringify(stored),
          encrypted: stored.length === archive.length && stored.every(({ ciphertext }) =>
            ciphertext instanceof ArrayBuffer && ciphertext.byteLength > 16),
          recordCount: (await reopened.unreadable(groupId)).length,
          messages: (await reopened.page(groupId, { limit: 10 })).messages,
          envelopeKeys: Object.keys(last).sort(),
          sameOperation: await receiveOperationId(extraMetadata) === operationIds.at(-1),
          wire: new TextDecoder().decode(last.ciphertext),
        };
      } finally {
        raw.close();
      }
    }, {
      entry, payloads: [invalidUtf8, [...new TextEncoder().encode(unsupported)]],
      packets: [malformed, unsupportedVersion, truncated, late, damaged, malformed, own, valid],
    });
    expect(result.outcomes).toEqual([...Array(7).fill("unreadable"), "stored"]);
    expect(result.confirmed).toEqual(Array(8).fill(true));
    expect(result.replay).toBe("already-confirmed");
    expect(result.archive).toEqual(Array(7).fill(true));
    expect(result.recordCount).toBe(7);
    expect(result.rawStored).not.toContain("待保留的不支援格式");
    expect(result.rawStored).not.toContain('"bytes"');
    expect(result.encrypted).toBe(true);
    expect(result.messages).toEqual([{
      ...expected, groupId: "receive-unreadable-group", id: "8", senderId: "peer",
    }]);
    // The delivery carries transport metadata only; the epoch bound is not
    // persisted with unreadable records (see receive-delivery.test.ts).
    expect(result.envelopeKeys).toEqual(["ciphertext", "epochBound", "groupId", "id", "senderId", "seq"]);
    expect(result.sameOperation).toBe(true);
    expect(result.wire).not.toContain(expected.threadId);
    expect(result.wire).not.toContain(String(expected.time));
    await expect(alice.page.getByRole("alert")).toContainText("有訊息無法讀取");
  });
});

test("較新的 MLS epoch 未同步時不得確認，同步後可收取原遞送", async ({
  browser, baseURL, viewport, isMobile, hasTouch,
}) => {
  const entry = await messageStorageEntry();
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice, bob }) => {
    const commit = await bob.port.evaluate(async (port) => Array.from(await port.createCommit(crypto.randomUUID())));
    await bob.port.evaluate((port, bytes) => port.applyCommit(crypto.randomUUID(), Uint8Array.from(bytes)), commit);
    const packet = await encryptTextMessage(bob, entry, "同步後可收取", 1);
    const result = await alice.port.evaluate(async (port, { entry, packet, commit }) => {
      const { openMessageStore, receiveMessage, receiveOperationId } =
        await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const store = openMessageStore("epoch-retry");
      const groupId = "epoch-retry-group";
      // The sequencer accepted Bob's commit, so the bound is ahead of Alice.
      const frame = {
        groupId, id: "epoch-message", seq: 1n, senderId: "peer", ciphertext: Uint8Array.from(packet), epochBound: 2n,
      };
      const operationId = await receiveOperationId(frame);
      const rejected = await receiveMessage(port, store, frame).then(() => false, () => true);
      const before = {
        confirmed: await port.isConfirmed(operationId),
        receipt: await port.recover(operationId),
        unreadable: (await store.unreadable(groupId)).length,
      };
      await port.applyCommit(crypto.randomUUID(), Uint8Array.from(commit));
      const outcome = await receiveMessage(port, store, frame);
      return { rejected, before, outcome, confirmed: await port.isConfirmed(operationId) };
    }, { entry, packet, commit });
    expect(result).toEqual({
      rejected: true,
      before: { confirmed: false, receipt: null, unreadable: 0 },
      outcome: "stored",
      confirmed: true,
    });
    await expect(alice.page.getByRole("alert")).toHaveCount(0);
  });
});

test("無法讀取的遞送儲存遇到配額不足時保留未確認結果", async ({
  browser, baseURL, viewport, isMobile, hasTouch,
}) => {
  const entry = await messageStorageEntry();
  await withPair(browser, { baseURL, viewport, isMobile, hasTouch }, async ({ alice }) => {
    const result = await alice.port.evaluate(async (port, entry) => {
      const { messageStorageEvents, openMessageStore, receiveMessage, receiveOperationId } =
        await import(`/assets/${entry}`) as typeof import("../../src/messages/browser");
      const store = openMessageStore("unreadable-quota");
      const groupId = "unreadable-quota-group";
      const frame = { groupId, id: "quota", seq: 1n, senderId: "peer", ciphertext: Uint8Array.of(0), epochBound: 1n };
      const operationId = await receiveOperationId(frame);
      let notices = 0;
      messageStorageEvents.addEventListener("unreadable", () => { notices += 1; });
      const add = IDBObjectStore.prototype.add;
      let faultInjected = false;
      IDBObjectStore.prototype.add = function (value, key) {
        const request = add.call(this, value, key);
        if (this.name === "conflicts" && value.kind === "unreadable") {
          const transaction = this.transaction;
          request.addEventListener("success", () => {
            faultInjected = true;
            Object.defineProperty(transaction, "error", { value: new DOMException("test quota", "QuotaExceededError") });
            transaction.abort();
          });
        }
        return request;
      };
      let rejected = false;
      try {
        await receiveMessage(port, store, frame);
      } catch {
        rejected = true;
      } finally {
        IDBObjectStore.prototype.add = add;
      }
      const before = {
        confirmed: await port.isConfirmed(operationId),
        receipt: (await port.recover(operationId))?.operation,
        unreadable: (await store.unreadable(groupId)).length,
        notices,
        bareConfirmationRejected: await port.confirm(operationId).then(() => false, () => true),
      };
      const outcome = await receiveMessage(port, store, frame);
      return {
        faultInjected, rejected, before, outcome,
        confirmed: await port.isConfirmed(operationId),
        notices,
        records: (await store.unreadable(groupId)).map(({ reason, bytes }) => ({ reason, bytes: [...bytes] })),
      };
    }, entry);
    expect(result).toEqual({
      faultInjected: true, rejected: true,
      before: { confirmed: false, receipt: "decryptReceived", unreadable: 0, notices: 0, bareConfirmationRejected: true },
      outcome: "unreadable",
      confirmed: true,
      notices: 1,
      records: [{ reason: "mls", bytes: [0] }],
    });
  });
});

test("建群回覆遺失後能取回原本的 commit 並完成 MLS 建群", async ({
  browser, context, baseURL, viewport, isMobile, hasTouch,
}) => {
  const operationId = "initial-group";
  const peer = await browser.newContext({ baseURL, viewport, isMobile, hasTouch });
  try {
    await dropCommittedReply(context, operationId);
    const alice = await openPort(await context.newPage(), "alice");
    const bob = await openPort(await peer.newPage(), "bob");
    const keyPackage = await bob.port.evaluate(async (port) => Array.from(await port.keyPackage(crypto.randomUUID())));
    const signal = await committedSignal(alice.page);
    const request = alice.port.evaluate((port, { operationId, keyPackage }) =>
      port.createGroup(operationId, Uint8Array.from(keyPackage)), { operationId, keyPackage }).catch(() => undefined);
    expect(await signal.evaluate(({ result }) => result)).toBe(operationId);
    const follower = await openAfterHandoff(context, "alice", alice.page);
    await request;
    const proposal = await follower.port.evaluate(async (port, operationId) => {
      const recovered = await port.recover(operationId);
      const pending = await port.pendingCommit();
      return { recovered: Array.from(recovered?.bytes ?? []), pending: Array.from(pending ?? []) };
    }, operationId);
    expect(proposal.pending).toEqual(proposal.recovered);
    expect(proposal.pending.length).toBeGreaterThan(0);
    const welcome = await follower.port.evaluate(async (port, bytes) =>
      Array.from(await port.applyCommit(crypto.randomUUID(), Uint8Array.from(bytes))), proposal.pending);
    await bob.port.evaluate((port, bytes) => port.join(crypto.randomUUID(), Uint8Array.from(bytes)), welcome);
    expect(await follower.port.evaluate((port) => port.pendingCommit())).toBeNull();
    expect(await decrypt(bob, await encrypt(follower, "建群已完成"))).toBe("建群已完成");
  } finally { await peer.close(); }
});

test("WASM free 發生例外後仍能還原快照繼續解密", async ({
  browser, context, baseURL, viewport, isMobile, hasTouch,
}) => {
  const peer = await browser.newContext({ baseURL, viewport, isMobile, hasTouch });
  try {
    await context.route("**/crypto-wasm/sovra_client_wasm.js", async (route) => {
      const response = await route.fetch();
      await route.fulfill({
        response,
        body: await response.text() + '\nDevice.prototype.free = function () { throw new Error("test free"); };',
      });
    });
    const { alice, bob } = await connectPair(context, peer);
    await expect(decrypt(alice, [1])).rejects.toThrow();
    expect(await decrypt(alice, await encrypt(bob, "錯誤後仍可解密"))).toBe("錯誤後仍可解密");
  } finally { await peer.close(); }
});

test("結果寫入失敗時快照一併回復，以原操作 ID 重試仍可解密", async ({
  browser, context, baseURL, viewport, isMobile, hasTouch,
}) => {
  const peer = await browser.newContext({ baseURL, viewport, isMobile, hasTouch });
  try {
    await context.route(/\/assets\/crypto\.worker-[^/]+\.js$/, async (route) => {
      const response = await route.fetch();
      const fault = `
        const add = IDBObjectStore.prototype.add;
        let failOnce = true;
        IDBObjectStore.prototype.add = function (value, key) {
          if (this.name === "results" && key?.[1] === "recoverable-write" && failOnce) {
            failOnce = false;
            throw new DOMException("test quota", "QuotaExceededError");
          }
          return add.call(this, value, key);
        };
      `;
      await route.fulfill({ response, body: fault + await response.text() });
    });
    const { alice, bob } = await connectPair(context, peer);
    const packet = await encrypt(bob, "交易回復後可讀");
    const run = () => alice.port.evaluate(async (port, packet) =>
      new TextDecoder().decode(await port.decrypt("recoverable-write", Uint8Array.from(packet))), packet);
    await expect(run()).rejects.toThrow();
    expect(await alice.port.evaluate((port) => port.recover("recoverable-write"))).toBeNull();
    expect(await run()).toBe("交易回復後可讀");
  } finally { await peer.close(); }
});
