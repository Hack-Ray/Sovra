import { randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

const handle = "c48863f3-2151-4532-a51c-06b415f29c36";
const token = "a3be7841-cb79-4874-ae50-3240834629da";
const secondPasskey = "0c1b6c86-98dd-4a9e-9d3b-0f1f6ff0a1f5";
const flow = "d624631a-2fa7-41b1-b26d-704c27d84413";
const registerButton = "使用 Passkey 註冊";
const loginButton = "使用 Passkey 登入";
const autofillField = "從瀏覽器建議中選擇 Passkey";

interface Setup {
  autofill?: boolean;
  beforeRegistration?: () => Promise<void>;
}

async function setupAuth(page: Page, { autofill = false, beforeRegistration }: Setup = {}) {
  await page.addInitScript((available) => {
    PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(available);
  }, autofill);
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
  let passkeys = [{ id: handle, created_at: null as number | null, current: true }];
  const loginBodies: unknown[] = [];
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
    if (endpoint.startsWith("/auth/passkeys")) {
      expect(request.headers().authorization).toBe(`Bearer ${token}`);
      if (request.method() === "GET") return route.fulfill({ json: { passkeys } });
      if (request.method() === "DELETE") {
        const id = endpoint.split("/").at(-1);
        passkeys = passkeys.filter((passkey) => passkey.id !== id);
        return route.fulfill({ status: 204 });
      }
      if (endpoint === "/auth/passkeys/finish") {
        expect(request.postDataJSON().credential.response.attestationObject).toMatch(/^[\w-]+$/);
        passkeys.push({ id: secondPasskey, created_at: 1_800_000_000, current: false });
        return route.fulfill({ status: 201 });
      }
    }
    expect(request.method()).toBe("POST");
    switch (endpoint) {
      case "/auth/passkeys/start":
      case "/auth/register/start":
        if (endpoint === "/auth/register/start") await beforeRegistration?.();
        return route.fulfill({ json: {
          flow,
          options: { publicKey: {
            challenge,
            rp: { name: "Sovra", id: "localhost" },
            user: { name: handle, displayName: "Sovra account", id: Buffer.from(handle.replaceAll("-", ""), "hex").toString("base64url") },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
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
      case "/auth/login/start": {
        const body = request.postDataJSON();
        loginBodies.push(body);
        return route.fulfill({ json: {
          flow,
          options: { publicKey: {
            challenge,
            rpId: "localhost",
            allowCredentials: body.login ? [{ type: "public-key", id: credentialId }] : [],
            userVerification: "required",
          } },
        } });
      }
      case "/auth/login/finish": {
        const body = request.postDataJSON();
        expect(body.flow).toBe(flow);
        expect(body.credential.id).toBe(credentialId);
        expect(body.credential.response.signature).toMatch(/^[\w-]+$/);
        expect(body.credential.response.userHandle).toMatch(/^[\w-]+$/);
        return route.fulfill({ json: { token, expires_in: 900 } });
      }
      default:
        throw new Error(`Unexpected auth endpoint: ${endpoint}`);
    }
  });
  return {
    expire() { expired = true; },
    sessionChecks: () => sessionChecks,
    loginBodies,
  };
}

async function register(page: Page) {
  await keyboardActivate(page, registerButton);
  await expect(page.getByRole("status")).toContainText("Passkey 已註冊");
}

async function forgetHandle(page: Page) {
  await page.evaluate(() => new Promise<void>((resolve, reject) => {
    const request = indexedDB.deleteDatabase("sovra-login");
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  }));
  await page.reload();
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
  await register(page);
  await page.reload();
  await expect(page.getByRole("button", { name: registerButton })).toBeDisabled();
  await keyboardActivate(page, loginButton);
  await expect(page).toHaveURL(/#\/chats$/);
  expect(auth.loginBodies).toEqual([{ login: handle }]);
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
  await register(page);
});

test("受保護端點回傳 401 時回到登入頁", async ({ page }) => {
  const auth = await setupAuth(page);
  await page.goto("/");
  await register(page);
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
  await setupAuth(page, { beforeRegistration: () => {
    started.resolve();
    return release.promise;
  } });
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
  await expect(page.getByRole("status")).toContainText("Passkey 已註冊");
  await keyboardActivate(second, registerButton);
  await expect(second.getByRole("status")).toContainText("已有登入代號");
  expect(duplicateRequests).toBe(0);
});

test("沒有登入代號的瀏覽器以可被發現的 Passkey 登入", async ({ page }) => {
  const auth = await setupAuth(page);
  await page.goto("/");
  await register(page);
  await forgetHandle(page);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await keyboardActivate(page, loginButton);
  await expect(page).toHaveURL(/#\/chats$/);
  expect(auth.loginBodies).toEqual([{}]);
});

test("保留登入代號時仍可改用其他 Passkey 登入", async ({ page }) => {
  const auth = await setupAuth(page);
  await page.goto("/");
  await register(page);
  await keyboardActivate(page, "使用其他 Passkey 登入");
  await expect(page).toHaveURL(/#\/chats$/);
  expect(auth.loginBodies).toEqual([{}]);
});

/** Holds the autofill request until the test picks a passkey, as a browser would. */
async function manualAutofill(page: Page) {
  await page.addInitScript(() => {
    const get = CredentialsContainer.prototype.get;
    CredentialsContainer.prototype.get = function ({ mediation, ...options } = {}) {
      if (mediation !== "conditional") return get.call(this, options);
      return new Promise((resolve, reject) => {
        options.signal!.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        window.addEventListener("pick-passkey", () => resolve(get.call(this, options)), { once: true });
      });
    };
  });
}

test("從自動填入選擇 Passkey 登入，且不需輸入文字", async ({ page }) => {
  await manualAutofill(page);
  const auth = await setupAuth(page, { autofill: true });
  await page.goto("/");
  await register(page);
  const field = page.getByLabel(autofillField);
  await expect(field).toHaveAttribute("autocomplete", "username webauthn");
  await expect.poll(() => auth.loginBodies.length).toBe(2);
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
  await page.evaluate(() => window.dispatchEvent(new Event("pick-passkey")));
  await expect(page).toHaveURL(/#\/chats$/);
  expect(auth.loginBodies).toEqual([{}, {}]);
});

test("按下登入時中止自動填入，再用按鈕登入", async ({ page }) => {
  await manualAutofill(page);
  const auth = await setupAuth(page, { autofill: true });
  await page.goto("/");
  await register(page);
  await expect(page.getByLabel(autofillField)).toBeVisible();
  await keyboardActivate(page, loginButton);
  await expect(page).toHaveURL(/#\/chats$/);
  expect(auth.loginBodies.at(-1)).toEqual({ login: handle });
});

async function openSettings(page: Page) {
  await page.goto("/");
  await register(page);
  await keyboardActivate(page, loginButton);
  await expect(page).toHaveURL(/#\/chats$/);
  await page.getByRole("link", { name: "設定", exact: true }).click();
  await expect(page.getByRole("listitem")).toHaveCount(1);
}

test("在設定頁新增與移除 Passkey，最後一把不可移除", async ({ page }) => {
  await setupAuth(page);
  await openSettings(page);
  const items = page.getByRole("listitem");
  await expect(items.getByRole("button")).toBeDisabled();

  await keyboardActivate(page, "新增 Passkey");
  await expect(items).toHaveCount(2);
  await expect(items.first()).toContainText("目前登入使用");
  await items.last().getByRole("button").click();
  await items.last().getByRole("button", { name: "取消" }).click();
  await expect(items).toHaveCount(2);
  await items.last().getByRole("button").click();
  await items.last().getByRole("button", { name: "確認移除" }).click();
  await expect(items).toHaveCount(1);
  await expect(items.getByRole("button")).toBeDisabled();
  await expect(page.getByRole("status")).toContainText("已移除 Passkey");
});

test("移除目前登入使用的 Passkey 後回到登入頁", async ({ page }) => {
  await setupAuth(page);
  await openSettings(page);
  await keyboardActivate(page, "新增 Passkey");
  const current = page.getByRole("listitem").filter({ hasText: "目前登入使用" });
  await expect(page.getByRole("listitem")).toHaveCount(2);
  await current.getByRole("button").click();
  await current.getByRole("button", { name: "確認移除" }).click();
  await expect(page).toHaveURL(/#\/login$/);
  await expect(page.getByRole("alert")).toContainText("已移除登入時使用的 Passkey");
});
