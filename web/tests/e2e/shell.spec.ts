import { expect, test } from "@playwright/test";

const pages = [
  { name: "登入", hash: "#/login" },
  { name: "對話列表", hash: "#/chats" },
  { name: "對話", hash: "#/chat" },
  { name: "設定", hash: "#/settings" }
];

test("桌機與手機都能透過導覽進入四個頁面", async ({ page }, info) => {
  await page.goto("/");
  const main = page.getByRole("main");
  const nav = page.getByRole("navigation");
  await expect(main.getByRole("heading", { level: 1 })).toHaveText("登入");

  await nav.getByRole("link", { name: "對話列表", exact: true }).click();
  await expect(main.getByRole("heading", { level: 1 })).toHaveText("對話列表");
  const navBox = await nav.boundingBox();
  const mainBox = await main.boundingBox();
  expect(navBox).not.toBeNull();
  expect(mainBox).not.toBeNull();
  if (info.project.name === "PC") {
    expect(navBox!.x + navBox!.width).toBeLessThanOrEqual(mainBox!.x + 1);
  } else {
    expect(navBox!.y + navBox!.height).toBeLessThanOrEqual(mainBox!.y + 1);
    expect(mainBox!.x).toBe(0);
  }

  for (const route of pages) {
    const link = nav.getByRole("link", { name: route.name, exact: true });
    await link.click();
    await expect(link).toHaveAttribute("aria-current", "page");
    await expect(main.getByRole("heading", { level: 1 })).toHaveText(route.name);
    expect(new URL(page.url()).hash).toBe(route.hash);
  }
  await page.goBack();
  await expect(main.getByRole("heading", { level: 1 })).toHaveText("對話");
});

test("外觀沿用系統，手動選擇在重載後保留", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/#/settings");
  const root = page.locator("html");
  const appearance = page.getByRole("combobox", { name: "外觀" });
  await expect(root).toHaveClass(/\bdk\b/);
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(15, 23, 42)");

  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).not.toHaveClass(/\bdk\b/);
  await appearance.selectOption("dark");
  await expect(root).toHaveClass(/\bdk\b/);
  await page.reload();
  await expect(appearance).toHaveValue("dark");
  await expect(root).toHaveClass(/\bdk\b/);

  await appearance.selectOption("system");
  await expect(root).not.toHaveClass(/\bdk\b/);
});

test("所有頁面只向同源發出請求，且從站內載入字型", async ({ context, page, baseURL }) => {
  const origin = new URL(baseURL!).origin;
  const external: string[] = [];
  const fonts = new Set<string>();
  const policyErrors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error" && /content security policy/i.test(message.text())) {
      policyErrors.push(message.text());
    }
  });
  context.on("request", (request) => {
    if (new URL(request.url()).origin !== origin) external.push(request.url());
    if (request.resourceType() === "font") fonts.add(request.url());
  });
  await context.route("**/*", async (route) => {
    if (new URL(route.request().url()).origin === origin) await route.continue();
    else await route.abort();
  });

  for (const { hash, name } of pages) {
    await page.goto("/" + hash);
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
    await page.evaluate(async () => {
      await document.fonts.ready;
    });
  }
  expect(external).toEqual([]);
  expect(policyErrors).toEqual([]);
  expect([...fonts].some((url) => /inter.*\.woff2/.test(url))).toBe(true);
  expect([...fonts].some((url) => /noto-sans-tc.*\.woff2/.test(url))).toBe(true);
});

test("正式頁面的 CSP 支援同源 WASM 且禁用 inline script", async ({ page }) => {
  const response = await page.goto("/");
  const policy = response?.headers()["content-security-policy"]
    ?? await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute("content");
  expect(policy).toMatch(/(?:^|;)\s*default-src 'self'(?:;|$)/);
  expect(policy).toMatch(/(?:^|;)\s*script-src 'self' 'wasm-unsafe-eval'(?:;|$)/);
  expect(policy).not.toContain("'unsafe-inline'");
  await expect(page.locator("script:not([src])")).toHaveCount(0);
});

test("PWA 可離線開啟靜態頁面，API 回應不進快取", async ({ context, page }) => {
  await context.route("**/api/pwa-probe", (route) => route.fulfill({ json: { probe: true } }));
  await page.goto("/");
  await page.evaluate(async () => {
    await navigator.serviceWorker.ready;
  });
  await expect.poll(() => page.evaluate(() => Boolean(navigator.serviceWorker.controller))).toBe(true);
  expect(await page.evaluate(async () => (await fetch("/api/pwa-probe")).json())).toEqual({ probe: true });
  expect(await page.evaluate(async () => Boolean(await caches.match("/api/pwa-probe")))).toBe(false);

  await context.setOffline(true);
  await page.reload();
  await expect(page.getByRole("heading", { name: "登入", exact: true })).toBeVisible();
});
