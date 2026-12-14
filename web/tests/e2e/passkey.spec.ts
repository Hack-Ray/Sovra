import { randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

const handle = "c48863f3-2151-4532-a51c-06b415f29c36";
const token = "a3be7841-cb79-4874-ae50-3240834629da";
const flow = "d624631a-2fa7-41b1-b26d-704c27d84413";
const registerButton = "使用 Passkey 註冊";
const loginButton = "使用 Passkey 登入";

async function setupAuth(page: Page, beforeRegistration?: () => Promise<void>) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  let credentialId: string | undefined;
  let expired = false;
  let sessionChecks = 0;
  await page.route("**/auth/**", async (route) => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    const challenge = randomBytes(32).toString("base64url");
    if (endpoint === "/auth/session") {
      sessionChecks++;
      expect(request.headers().authorization).toBe(`Bearer ${token}`);
      return route.fulfill({ status: expired ? 401 : 204 });
    }
    expect(request.method()).toBe("POST");
    switch (endpoint) {
      case "/auth/register/start":
        await beforeRegistration?.();
        return route.fulfill({ json: {
          flow,
          options: { publicKey: {
            challenge,
            rp: { name: "Sovra", id: "localhost" },
            user: { name: handle, displayName: "Sovra account", id: Buffer.from(handle.replaceAll("-", ""), "hex").toString("base64url") },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { userVerification: "required" },
            attestation: "none",
          } },
        } });
      case "/auth/register/finish": {
        const body = request.postDataJSON();
        expect(body.flow).toBe(flow);
        expect(body.credential.response.attestationObject).toMatch(/^[\w-]+$/);
        credentialId = body.credential.id;
        return route.fulfill({ status: 201, json: { login: handle } });
      }
      case "/auth/login/start":
        expect(request.postDataJSON()).toEqual({ login: handle });
        expect(credentialId).toBeDefined();
        return route.fulfill({ json: {
          flow,
          options: { publicKey: {
            challenge,
            rpId: "localhost",
            allowCredentials: [{ type: "public-key", id: credentialId }],
            userVerification: "required",
          } },
        } });
      case "/auth/login/finish": {
        const body = request.postDataJSON();
        expect(body.flow).toBe(flow);
        expect(body.credential.id).toBe(credentialId);
        expect(body.credential.response.signature).toMatch(/^[\w-]+$/);
        return route.fulfill({ json: { token, expires_in: 900 } });
      }
      default:
        throw new Error(`Unexpected auth endpoint: ${endpoint}`);
    }
  });
  return {
    expire() { expired = true; },
    sessionChecks: () => sessionChecks,
  };
}

async function keyboardActivate(page: Page, name: string) {
  const button = page.getByRole("button", { name });
  await expect(button).toBeEnabled();
  await button.focus();
  await button.press("Enter");
}

test("重新整理後以公開登入代號登入，權杖只留在記憶體", async ({ page }) => {
  const auth = await setupAuth(page);
  await page.goto("/");
  await keyboardActivate(page, registerButton);
  await expect(page.getByRole("button", { name: loginButton })).toBeEnabled();
  await page.reload();
  await keyboardActivate(page, loginButton);
  await expect(page).toHaveURL(/#\/chats$/);
  await expect.poll(auth.sessionChecks).toBeGreaterThan(0);

  const storage = await page.evaluate(async () => {
    const databases = await indexedDB.databases();
    const records = await Promise.all(databases.map(async ({ name }) => {
      const database = await new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open(name!);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        return await Promise.all(Array.from(database.objectStoreNames).map((name) => new Promise((resolve, reject) => {
          const request = database.transaction(name).objectStore(name).getAll();
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        })));
      } finally {
        database.close();
      }
    }));
    return { indexedDB: JSON.stringify(records), other: JSON.stringify([document.cookie, { ...localStorage }, { ...sessionStorage }]) };
  });
  expect(storage.indexedDB).toContain(handle);
  expect(storage.indexedDB).not.toContain(token);
  expect(storage.other).not.toContain(handle);
  expect(storage.other).not.toContain(token);
  const checks = auth.sessionChecks();
  await page.reload();
  await page.getByRole("link", { name: "登入", exact: true }).click();
  await expect(page.getByRole("button", { name: loginButton })).toBeEnabled();
  expect(auth.sessionChecks()).toBe(checks);
});

test("取消 Passkey 驗證後仍可重試", async ({ page }) => {
  await setupAuth(page);
  await page.addInitScript(() => {
    const create = CredentialsContainer.prototype.create;
    let first = true;
    CredentialsContainer.prototype.create = function (options) {
      if (!first) return create.call(this, options);
      first = false;
      return Promise.reject(new DOMException("cancelled", "NotAllowedError"));
    };
  });
  await page.goto("/");
  await keyboardActivate(page, registerButton);
  await expect(page.getByRole("alert")).toContainText(/取消.*重試/);
  await keyboardActivate(page, registerButton);
  await expect(page.getByRole("button", { name: loginButton })).toBeEnabled();
});

test("受保護端點回傳 401 時回到登入頁", async ({ page }) => {
  const auth = await setupAuth(page);
  await page.goto("/");
  await keyboardActivate(page, registerButton);
  await keyboardActivate(page, loginButton);
  await expect.poll(auth.sessionChecks).toBeGreaterThan(0);
  auth.expire();
  await page.getByRole("link", { name: "對話", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("工作階段已過期");
  await expect(page).toHaveURL(/#\/login$/);
});

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

test("兩個分頁同時註冊時只送出第一筆註冊", async ({ context, page }) => {
  const started = deferred();
  const release = deferred();
  await setupAuth(page, () => {
    started.resolve();
    return release.promise;
  });
  const second = await context.newPage();
  let duplicateRequests = 0;
  await second.route("**/auth/register/start", (route) => {
    duplicateRequests++;
    return route.fulfill({ status: 503 });
  });
  await Promise.all([page.goto("/"), second.goto("/")]);
  await keyboardActivate(page, registerButton);
  try {
    await started.promise;
    await keyboardActivate(second, registerButton);
    await expect(second.getByRole("alert")).toContainText("分頁");
  } finally {
    release.resolve();
  }
  await expect(page.getByRole("button", { name: loginButton })).toBeEnabled();
  await keyboardActivate(second, registerButton);
  await expect(second.getByRole("button", { name: loginButton })).toBeEnabled();
  expect(duplicateRequests).toBe(0);
});
