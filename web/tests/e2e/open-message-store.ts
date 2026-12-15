import { readdir } from "node:fs/promises";
import type { Page } from "@playwright/test";
import type { MessageStore } from "../../src/messages/store";

export async function openStore(page: Page, profile = "test-profile") {
  await page.goto("/#/settings");
  const files = await readdir(new URL("../../dist/assets/", import.meta.url));
  const entry = files.find((file) => /^message-storage-[^/]+\.js$/.test(file));
  if (!entry) throw new Error("Missing built message storage entry");
  return page.evaluateHandle(async ({ entry, profile }) => {
    const { openMessageStore } = await import(`/assets/${entry}`);
    return openMessageStore(profile) as MessageStore;
  }, { entry, profile });
}
