import { checkPosition, checkQuery, comparePosition, exportData, matchesQuery, messagePage } from "./record";
import type { LocalMessage, LocalReadPosition, MessagePosition, MessageQuery, MessageStore } from "./store";

export class MemoryMessageStore implements MessageStore {
  private readonly messages = new Map<string, Map<string, LocalMessage>>();
  private readonly reads = new Map<string, Map<string | null, LocalReadPosition>>();

  async put(messages: readonly LocalMessage[]): Promise<void> {
    for (const message of messages) checkPosition(message);
    for (const message of messages) {
      const group = this.messages.get(message.groupId) ?? new Map<string, LocalMessage>();
      group.set(message.id, { ...message });
      this.messages.set(message.groupId, group);
    }
  }

  async page(groupId: string, query: MessageQuery) {
    checkQuery(query);
    const messages = [...this.messages.get(groupId)?.values() ?? []]
      .filter((message) => (!query.before || comparePosition(message, query.before) < 0) && matchesQuery(message, query))
      .sort((left, right) => comparePosition(right, left))
      .slice(0, query.limit + 1)
      .map((message) => ({ ...message }));
    return messagePage(messages, query.limit);
  }

  async readPosition(groupId: string, threadId: string | null): Promise<MessagePosition | null> {
    const position = this.reads.get(groupId)?.get(threadId);
    return position ? { id: position.id, time: position.time } : null;
  }

  async markRead(groupId: string, position: LocalReadPosition): Promise<void> {
    checkPosition(position);
    const group = this.reads.get(groupId) ?? new Map<string | null, LocalReadPosition>();
    const previous = group.get(position.threadId);
    if (!previous || comparePosition(previous, position) < 0) {
      group.set(position.threadId, { ...position });
      this.reads.set(groupId, group);
    }
  }

  async clearGroup(groupId: string): Promise<void> {
    this.messages.delete(groupId);
    this.reads.delete(groupId);
  }

  async clear(): Promise<void> {
    this.messages.clear();
    this.reads.clear();
  }

  exportEncrypted(groupId: string, key: CryptoKey) {
    const messages = [...this.messages.get(groupId)?.values() ?? []];
    const group = this.reads.get(groupId);
    const reads = group ? [{ groupId, positions: [...group.values()] }] : [];
    return exportData(key, messages, reads);
  }
}
