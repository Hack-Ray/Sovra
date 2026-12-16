import {
  checkPosition, checkQuery, checkReceivedOperationId, comparePosition, copyUnreadable, exportData, matchesQuery, messagePage,
  prepareMessageBatch, sameMessage, sameUnreadable, validateMessageProfile,
} from "./record";
import { MessageStorageConflictError } from "./store";
import type {
  LocalMessage, LocalMessageConflict, LocalReadPosition, MessagePosition, MessageQuery, MessageStore,
  ReceivedMessageDisposition, UnreadableDelivery,
} from "./store";

type DeliveryFailure = LocalMessageConflict | UnreadableDelivery;

export class MemoryMessageStore implements MessageStore {
  private readonly messages = new Map<string, Map<string, LocalMessage>>();
  private readonly reads = new Map<string, Map<string | null, LocalReadPosition>>();
  private readonly failures = new Map<string, Map<string, DeliveryFailure>>();

  constructor(private readonly profile: string) {
    validateMessageProfile(profile);
  }

  async putReceived(operationId: string, input: LocalMessage): Promise<ReceivedMessageDisposition> {
    checkReceivedOperationId(operationId);
    const [message] = prepareMessageBatch([input]);
    const failures = this.failures.get(message.groupId) ?? new Map<string, DeliveryFailure>();
    const previous = failures.get(operationId);
    if (previous) {
      if (!("message" in previous) || !sameMessage(previous.message, message)) throw new MessageStorageConflictError();
      return "conflict";
    }

    const group = this.messages.get(message.groupId) ?? new Map<string, LocalMessage>();
    const original = group.get(message.id);
    if (original && !sameMessage(original, message)) {
      failures.set(operationId, { operationId, message });
      this.failures.set(message.groupId, failures);
      return "conflict";
    }
    if (!original) {
      group.set(message.id, message);
      this.messages.set(message.groupId, group);
    }
    return "stored";
  }

  async conflicts(groupId: string): Promise<LocalMessageConflict[]> {
    return [...this.failures.get(groupId)?.values() ?? []]
      .filter((record) => "message" in record)
      .map(({ operationId, message }) => ({ operationId, message: { ...message } }));
  }

  async putUnreadable(input: UnreadableDelivery): Promise<void> {
    const record = copyUnreadable(input);
    const { groupId, operationId } = record;
    const failures = this.failures.get(groupId) ?? new Map<string, DeliveryFailure>();
    const previous = failures.get(operationId);
    if (previous) {
      if ("message" in previous || !sameUnreadable(previous, record)) throw new MessageStorageConflictError();
      return;
    }
    failures.set(operationId, record);
    this.failures.set(groupId, failures);
  }

  async unreadable(groupId: string): Promise<UnreadableDelivery[]> {
    return [...this.failures.get(groupId)?.values() ?? []]
      .filter((record) => "reason" in record)
      .map((record) => ({ ...record, bytes: record.bytes.slice() }));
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
    this.failures.delete(groupId);
  }

  async clear(): Promise<void> {
    this.messages.clear();
    this.reads.clear();
    this.failures.clear();
  }

  async exportEncrypted(groupId: string, key: CryptoKey) {
    const messages = [...this.messages.get(groupId)?.values() ?? []];
    const group = this.reads.get(groupId);
    const reads = group ? [{ groupId, positions: [...group.values()] }] : [];
    const [conflicts, unreadable] = await Promise.all([this.conflicts(groupId), this.unreadable(groupId)]);
    return exportData(key, this.profile, groupId, messages, reads, conflicts, unreadable);
  }
}
