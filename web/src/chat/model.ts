import type { ChatTransport, SendFrame } from "./transport";

export interface Conversation {
  id: string;
  title: string;
  subtitle: string;
  kind: "direct" | "channel";
  avatar: string;
  unread: number;
}

export interface ChatMessage {
  id: string;
  conversationId: string;
  author: string;
  text: string;
  own: boolean;
  status: "pending" | "delivered" | "failed";
  time: string;
  threadId?: string;
  replyTo?: string;
  recalled?: boolean;
}

export interface ChatSnapshot {
  conversations: Conversation[];
  messages: ChatMessage[];
}

export interface ChatModel {
  subscribe(listener: (snapshot: ChatSnapshot) => void): () => void;
  send(conversationId: string, text: string, replyTo?: string, threadId?: string): Promise<void>;
  retry(messageId: string): Promise<void>;
  recall(messageId: string): void;
}

const conversations: Conversation[] = [
  { id: "direct", title: "陳嘉", subtitle: "已驗證聯絡人", kind: "direct", avatar: "陳", unread: 2 },
  { id: "channel", title: "部署", subtitle: "Sovra 開發組", kind: "channel", avatar: "#", unread: 3 },
  { id: "direct-wang", title: "王小安", subtitle: "已驗證聯絡人", kind: "direct", avatar: "王", unread: 0 },
  { id: "channel-team", title: "開發組", subtitle: "團隊頻道", kind: "channel", avatar: "#", unread: 0 },
];

function history(size: number): ChatMessage[] {
  const direct = size > 0
    ? Array.from({ length: size }, (_, index): ChatMessage => ({
        id: `history-${index + 1}`,
        conversationId: "direct",
        author: index % 3 ? "陳嘉" : "你",
        text: `測試訊息 ${index + 1}`,
        own: index % 3 === 0,
        status: "delivered",
        time: "上午 10:24",
      }))
    : [
        {
          id: "direct-design", conversationId: "direct", author: "陳嘉",
          text: "設計稿可以先傳給我嗎？我晚上回家看。",
          time: "上午 10:24", own: false, status: "delivered",
        } satisfies ChatMessage,
        {
          id: "direct-confirmed", conversationId: "direct", author: "你",
          text: "我打包一下，原始影片比較大。",
          time: "上午 10:26", own: true, status: "delivered",
        } satisfies ChatMessage,
      ];
  return [
    ...direct,
    {
      id: "channel-design", conversationId: "channel", author: "林語",
      text: "正式環境部署改用藍綠切換",
      time: "上午 10:24", own: false, status: "delivered",
    },
    {
      id: "channel-reply", conversationId: "channel", author: "陳嘉", threadId: "channel-design",
      text: "我先確認行動版的流程。",
      time: "上午 10:28", own: false, status: "delivered",
    },
    {
      id: "channel-review", conversationId: "channel", author: "陳嘉",
      text: "明天十點一起檢查這個版本。",
      time: "上午 11:52", own: false, status: "delivered",
    },
    {
      id: "channel-ci", conversationId: "channel", author: "林語",
      text: "部署流程增加瀏覽器驗證",
      time: "中午 12:08", own: false, status: "delivered",
    },
    {
      id: "channel-backup", conversationId: "channel", author: "王小安",
      text: "驗證備份還原與回滾流程",
      time: "下午 1:15", own: false, status: "delivered",
    },
    {
      id: "wang-start", conversationId: "direct-wang", author: "王小安",
      text: "有空再一起確認交付清單。",
      time: "昨天", own: false, status: "delivered",
    },
    {
      id: "team-start", conversationId: "channel-team", author: "林語",
      text: "今天的進度放在這個頻道。",
      time: "昨天", own: false, status: "delivered",
    },
  ];
}

export function createChatModel(transport: ChatTransport, historySize = 0): ChatModel {
  const rows = new Map(history(historySize).map((message) => [message.id, message]));
  const outbox = new Map<string, SendFrame>();
  const listeners = new Set<(snapshot: ChatSnapshot) => void>();
  const time = new Intl.DateTimeFormat("zh-TW", { hour: "numeric", minute: "2-digit" });

  function snapshot(): ChatSnapshot {
    return {
      conversations: conversations.map((conversation) => ({ ...conversation })),
      messages: Array.from(rows.values(), (message) => ({ ...message })),
    };
  }

  function notify(): void {
    for (const listener of listeners) listener(snapshot());
  }

  async function deliver(message: ChatMessage, frame: SendFrame): Promise<void> {
    message.status = "pending";
    notify();
    try {
      const delivery = await transport.send(frame);
      if (delivery.envelope.id !== message.id || delivery.envelope.group !== message.conversationId) {
        throw new Error("Unexpected chat delivery");
      }
    } catch {
      message.status = "failed";
      notify();
      return;
    }
    outbox.delete(message.id);
    message.status = "delivered";
    notify();
  }

  return {
    subscribe(listener) {
      listeners.add(listener);
      listener(snapshot());
      return () => { listeners.delete(listener); };
    },
    async send(conversationId, input, replyTo, threadId) {
      const text = input.trim();
      const conversation = conversations.find(({ id }) => id === conversationId);
      if (!text || !conversation) return;
      if (threadId) {
        const root = rows.get(threadId);
        if (conversation.kind !== "channel" || root?.conversationId !== conversationId || root.threadId || root.recalled) return;
      }
      if (replyTo) {
        const target = rows.get(replyTo);
        if (target?.conversationId !== conversationId || target.recalled) return;
        if (target.threadId !== threadId && target.id !== threadId) return;
      }

      const id = crypto.randomUUID();
      const message: ChatMessage = {
        id, conversationId, author: "你", text, own: true, status: "pending", time: time.format(new Date()),
        ...(replyTo ? { replyTo } : {}),
        ...(threadId ? { threadId } : {}),
      };
      // The in-memory preview uses an opaque fixture. No text is passed to the transport.
      const frame: SendFrame = {
        type: "send",
        envelope: { id, group: conversationId, sender: "local-device", kind: "application", epoch: 0n, ciphertext: crypto.getRandomValues(new Uint8Array(16)) },
      };
      rows.set(id, message);
      outbox.set(id, frame);
      await deliver(message, frame);
    },
    async retry(id) {
      const message = rows.get(id);
      const frame = outbox.get(id);
      if (message?.status === "failed" && frame) await deliver(message, frame);
    },
    recall(id) {
      const message = rows.get(id);
      if (!message?.own || message.status !== "delivered" || message.recalled) return;
      message.recalled = true;
      message.text = "";
      notify();
    },
  };
}
