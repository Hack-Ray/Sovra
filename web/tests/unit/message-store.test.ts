import { expect, test } from "vitest";
import { MemoryMessageStore } from "../../src/messages/memory";
import type { LocalMessage, MessagePosition } from "../../src/messages/store";

test("一萬筆訊息以穩定游標分頁，清除群組時保留其他群組", async () => {
  const store = new MemoryMessageStore();
  const groupId = "first";
  const messages = Array.from({ length: 10_000 }, (_, i): LocalMessage => ({
    groupId,
    id: String(i).padStart(5, "0"),
    time: Math.floor(i / 4),
    text: "測試訊息",
    threadId: null,
  }));
  await store.put([...[...messages].reverse(), { ...messages[0], groupId: "second" }]);
  const ids: string[] = [];
  let before: MessagePosition | undefined;
  do {
    const page = await store.page(groupId, { limit: 57, before });
    ids.push(...page.messages.map(({ id }) => id));
    before = page.next;
  } while (before && ids.length <= messages.length);

  expect(ids).toEqual([...messages].reverse().map(({ id }) => id));
  await store.clearGroup(groupId);
  expect((await store.page(groupId, { limit: 1 })).messages).toEqual([]);
  expect((await store.page("second", { limit: 1 })).messages).toHaveLength(1);
});
