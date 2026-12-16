import {
  checkPosition, checkQuery, checkReceivedOperationId, comparePosition, exportData, matchesQuery, messagePage, prepareMessageBatch,
  sameMessage, validateMessageProfile,
} from "./record";
import { MessageStorageConflictError } from "./store";
import type {
  LocalMessage, LocalMessageConflict, LocalReadPosition, MessagePosition, MessageQuery, MessageStore,
  ReceivedMessageDisposition,
} from "./store";

export class MemoryMessageStore implements MessageStore {
  private readonly messages = new Map<string, Map<string, LocalMessage>>();
  private readonly reads = new Map<string, Map<string | null, LocalReadPosition>>();
  private readonly receivedConflicts = new Map<string, Map<string, LocalMessage>>();

  constructor(private readonly profile: string) {
    validateMessageProfile(profile);
  }

  async putReceived(operationId: string, input: LocalMessage): Promise<ReceivedMessageDisposition> {
    checkReceivedOperationId(operationId);
    const [message] = prepareMessageBatch([input]);
    const conflicts = this.receivedConflicts.get(message.groupId) ?? new Map<string, LocalMessage>();
    const previous = conflicts.get(operationId);
    if (previous) {
      if (!sameMessage(previous, message)) throw new MessageStorageConflictError();
      return "conflict";
    }

    const group = this.messages.get(message.groupId) ?? new Map<string, LocalMessage>();
    const original = group.get(message.id);
    if (original && !sameMessage(original, message)) {
      conflicts.set(operationId, message);
      this.receivedConflicts.set(message.groupId, conflicts);
      return "conflict";
    }
    if (!original) {
      group.set(message.id, message);
      this.messages.set(message.groupId, group);
    }
    return "stored";
  }

  async conflicts(groupId: string): Promise<LocalMessageConflict[]> {
    return [...this.receivedConflicts.get(groupId) ?? []]
      .map(([operationId, message]) => ({ operationId, message: { ...message } }));
  }

  async put(messages: readonly LocalMessage[]): Promise<void> {
    const batch = prepareMessageBatch(messages);
    for (const message of batch) {
      const existing = this.messages.get(message.groupId)?.get(message.id);
      if (existing && !sameMessage(existing, message)) throw new MessageStorageConflictError();
    }
    for (const message of batch) {
      const group = this.messages.get(message.groupId) ?? new Map<string, LocalMessage>();
      if (!group.has(message.id)) group.set(message.id, message);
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
    this.receivedConflicts.delete(groupId);
  }

  async clear(): Promise<void> {
    this.messages.clear();
    this.reads.clear();
    this.receivedConflicts.clear();
  }

  async exportEncrypted(groupId: string, key: CryptoKey) {
    const messages = [...this.messages.get(groupId)?.values() ?? []];
    const group = this.reads.get(groupId);
    const reads = group ? [{ groupId, positions: [...group.values()] }] : [];
    return exportData(key, this.profile, groupId, messages, reads, await this.conflicts(groupId));
  }
}
