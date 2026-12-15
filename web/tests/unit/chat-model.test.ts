import { expect, test, vi } from "vitest";
import { createChatModel, type ChatSnapshot } from "../../src/chat/model";
import { InMemoryTransport, type SendFrame } from "../../src/chat/transport";

function observe(model: ReturnType<typeof createChatModel>) {
  let snapshot: ChatSnapshot = { conversations: [], messages: [] };
  const unsubscribe = model.subscribe((update) => { snapshot = update; });
  return { messages: () => snapshot.messages, unsubscribe };
}

function sendFrame(id: string, group = "direct"): SendFrame {
  return {
    type: "send",
    envelope: { id, group, sender: "device", kind: "application", epoch: 1n, ciphertext: Uint8Array.of(1, 2, 3) },
  };
}

test("首次失敗會保留訊息，並行重送沿用原封包與 ID", async () => {
  const transport = new InMemoryTransport({ failFirst: true });
  const send = vi.spyOn(transport, "send");
  const model = createChatModel(transport);
  const { messages } = observe(model);

  const original = model.send("direct", "重新傳送");
  expect(messages().at(-1)?.status).toBe("pending");
  await original;
  const failed = messages().at(-1);
  expect(failed).toMatchObject({ own: true, text: "重新傳送", status: "failed" });
  if (!failed) throw new Error("Message missing");
  await Promise.all([model.retry(failed.id), model.retry(failed.id)]);

  expect(send).toHaveBeenCalledTimes(2);
  expect(send.mock.calls[1][0]).toEqual(send.mock.calls[0][0]);
  expect(send.mock.calls[0][0].envelope).not.toHaveProperty("text");
  expect(messages().filter(({ id }) => id === failed.id)).toEqual([{ ...failed, status: "delivered" }]);
});

test("討論串獨立於頻道主列表且回覆引用保留", async () => {
  const model = createChatModel(new InMemoryTransport());
  const { messages } = observe(model);
  const topLevel = () => messages().filter(({ conversationId, threadId }) => conversationId === "channel" && !threadId);
  const original = topLevel();
  await model.send("channel", "查看這個提案", "channel-design", "channel-design");
  await model.send("direct", "無效的跨對話回覆", "channel-design");

  expect(topLevel()).toEqual(original);
  expect(messages().filter(({ threadId }) => threadId === "channel-design")).toHaveLength(2);
  expect(messages().at(-1)).toMatchObject({
    text: "查看這個提案", replyTo: "channel-design", threadId: "channel-design", status: "delivered",
  });
});

test("收回只清除自己的已送達訊息內容，保留訊息位置", async () => {
  const model = createChatModel(new InMemoryTransport());
  const { messages } = observe(model);
  model.recall("direct-design");
  model.recall("direct-confirmed");
  expect(messages().find(({ id }) => id === "direct-design")).toMatchObject({ own: false, status: "delivered" });
  expect(messages().find(({ id }) => id === "direct-confirmed")).toMatchObject({
    conversationId: "direct", text: "", recalled: true, status: "delivered",
  });
});

test("傳輸以群組序列去重，從已確認位置補送", async () => {
  const local = new InMemoryTransport();
  const one = sendFrame("one");
  const two = sendFrame("two");
  expect((await local.send(one)).seq).toBe(1n);
  expect((await local.send(one)).seq).toBe(1n);
  expect((await local.send(two)).seq).toBe(2n);
  const group = "direct";
  await local.acknowledge({ type: "ack", group, upto: 1n });
  await local.acknowledge({ type: "ack", group, upto: 0n });

  expect(await local.resume(group)).toEqual([{ type: "deliver", seq: 2n, envelope: two.envelope }]);
  await expect(local.acknowledge({ type: "ack", group, upto: 3n })).rejects.toThrow("Invalid chat cursor");
  await expect(local.send({ ...one, envelope: { ...one.envelope, sender: "other" } })).rejects.toThrow("Chat envelope conflict");
  expect((await local.send(sendFrame("one", "channel"))).seq).toBe(1n);
});
