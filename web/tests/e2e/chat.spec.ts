import { expect, test } from "@playwright/test";

test("傳送失敗時以同一則訊息重送，送達後可收回", async ({ page }) => {
  await page.goto("/?chat=retry#/chat");
  const composer = page.getByRole("textbox", { name: "訊息", exact: true });
  await composer.fill("重送驗收訊息");
  await page.getByRole("button", { name: "送出", exact: true }).click();
  const message = page.getByTestId("chat-message").filter({ hasText: "重送驗收訊息" });
  await expect(message).toHaveCount(1);
  await message.getByRole("button", { name: "重送", exact: true }).click();
  await expect(message).toContainText("已送達");
  await expect(message).toHaveCount(1);
  await message.getByRole("button", { name: "收回", exact: true }).click();
  await expect(page.getByText("重送驗收訊息", { exact: true })).toHaveCount(0);
});

test("頻道的討論串回覆只出現在討論串，主列表顯示回覆數", async ({ page }) => {
  await page.goto("/#/chats");
  await page.getByRole("button", { name: /部署/ }).click();
  const root = page.getByTestId("chat-message").filter({ hasText: "正式環境部署改用藍綠切換" });
  const open = root.getByTestId("thread-toggle");
  await open.click();
  const thread = page.getByRole("complementary", { name: "討論串", exact: true });
  const earlier = await open.textContent();
  await thread.getByRole("textbox", { name: "討論串回覆" }).fill("只出現在討論串的訊息");
  await thread.getByRole("button", { name: "送出回覆", exact: true }).click();
  await expect(thread.getByText("只出現在討論串的訊息", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "訊息列表", exact: true }).getByText("只出現在討論串的訊息", { exact: true })).toHaveCount(0);
  const count = Number(earlier?.match(/\d+/)?.[0] ?? 0);
  await expect(open).toContainText(`${count + 1} 則回覆`);
});

test("一千則訊息可捲動到兩端，DOM 只保留視窗附近的列", async ({ page }, info) => {
  await page.goto("/?chat=history#/chat");
  const viewport = page.getByTestId("message-scroll");
  await expect(viewport.getByText("測試訊息 1000", { exact: true })).toBeVisible();
  const lastReply = viewport.getByTestId("chat-message")
    .filter({ has: page.getByText("測試訊息 1000", { exact: true }) })
    .getByRole("button", { name: "回覆", exact: true });
  await lastReply.press("Home");
  await expect(viewport).toBeFocused();
  await expect(viewport.getByText("測試訊息 1", { exact: true })).toBeVisible();
  const metrics = await viewport.evaluate(async (element) => {
    const frames: number[] = [];
    let previous = performance.now();
    let peakRows = 0;
    for (let index = 1; index <= 30; index += 1) {
      const scrollEnd = element.scrollHeight - element.clientHeight;
      element.scrollTop = (scrollEnd * index) / 30;
      const now = await new Promise<number>((resolve) => requestAnimationFrame(resolve));
      frames.push(now - previous);
      previous = now;
      peakRows = Math.max(peakRows, element.querySelectorAll('[data-testid="chat-message"]').length);
    }
    frames.sort((left, right) => left - right);
    return { peakRows, medianFrameMs: frames[15], p95FrameMs: frames[28] };
  });
  await viewport.press("End");
  await expect(viewport.getByText("測試訊息 1000", { exact: true })).toBeVisible();
  expect(metrics.peakRows).toBeLessThan(100);
  await info.attach("scroll-metrics", { body: JSON.stringify(metrics), contentType: "application/json" });
  console.info(`[chat scroll ${info.project.name}] ${JSON.stringify(metrics)}`);
});

for (const scheme of ["light", "dark"] as const) {
  test(`${scheme === "light" ? "淺色" : "深色"}的對話列表、一對一與頻道畫面`, async ({ page }, info) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto("/#/chats");
    await expect(page.getByRole("button", { name: /陳嘉/ })).toBeVisible();
    await info.attach("04-conversations", { body: await page.screenshot(), contentType: "image/png" });
    await page.getByRole("button", { name: /陳嘉/ }).click();
    await expect(page.getByRole("textbox", { name: "訊息", exact: true })).toBeInViewport({ ratio: 1 });
    await info.attach("05-direct", { body: await page.screenshot(), contentType: "image/png" });
    await page.getByRole("link", { name: "對話列表", exact: true }).click();
    await page.getByRole("button", { name: /部署/ }).click();
    await expect(page.getByText("正式環境部署改用藍綠切換", { exact: true })).toBeVisible();
    await info.attach("06-channel", { body: await page.screenshot(), contentType: "image/png" });
    await page.getByTestId("chat-message").filter({ hasText: "正式環境部署改用藍綠切換" })
      .getByTestId("thread-toggle").click();
    await expect(page.getByRole("complementary", { name: "討論串", exact: true })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "討論串回覆", exact: true })).toBeInViewport({ ratio: 1 });
    await info.attach("06-thread", { body: await page.screenshot(), contentType: "image/png" });
  });
}
