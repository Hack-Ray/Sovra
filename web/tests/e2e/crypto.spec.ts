import { readdir } from "node:fs/promises";
import { expect, test, type Browser, type BrowserContext, type BrowserContextOptions, type JSHandle, type Page } from "@playwright/test";
import type { CryptoPort } from "../../src/crypto/port";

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
    Array.from(await port.encrypt(new TextEncoder().encode(text))), text);
}

function decrypt(tab: Tab, packet: number[]) {
  return tab.port.evaluate(async (port, input) =>
    new TextDecoder().decode(await port.decrypt(Uint8Array.from(input))), packet);
}

async function connectPair(aliceContext: BrowserContext, bobContext: BrowserContext) {
  const alice = await openPort(await aliceContext.newPage(), "alice");
  const bob = await openPort(await bobContext.newPage(), "bob");
  const keyPackage = await bob.port.evaluate(async (port) => Array.from(await port.keyPackage()));
  const proposal = await alice.port.evaluate(async (port, input) =>
    Array.from(await port.createGroup(Uint8Array.from(input))), keyPackage);
  await expect(encrypt(alice, "尚未確認")).rejects.toThrow();
  const welcome = await alice.port.evaluate(async (port, proposal) =>
    Array.from(await port.applyCommit(Uint8Array.from(proposal))), proposal);
  expect(welcome.length).toBeGreaterThan(0);
  await bob.port.evaluate((port, input) => port.join(Uint8Array.from(input)), welcome);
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
    const proposal = await alice.port.evaluate(async (port) => Array.from(await port.createCommit()));
    await alice.port.evaluate((port, input) => port.applyCommit(Uint8Array.from(input)), proposal);
    await bob.port.evaluate((port, input) => port.applyCommit(Uint8Array.from(input)), proposal);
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
