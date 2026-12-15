import { readdir } from "node:fs/promises";
import { expect, test, type Browser, type BrowserContext, type BrowserContextOptions, type JSHandle, type Page } from "@playwright/test";
import type { CryptoPort } from "../../src/crypto/port";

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
    const files = await readdir(new URL("../../dist/assets/", import.meta.url));
    const entry = files.find((file) => /^message-storage-[^/]+\.js$/.test(file));
    expect(entry).toBeTruthy();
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
