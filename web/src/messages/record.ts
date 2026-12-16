import { MessageStorageConflictError } from "./store";
import type {
  EncryptedMessageExport, LocalMessage, LocalMessageConflict, LocalReadPosition, MessagePage, MessagePosition, MessageQuery,
} from "./store";

export interface SealedRecord {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

export interface ReadPositions {
  groupId: string;
  positions: LocalReadPosition[];
}

export function validateMessageProfile(profile: string): void {
  if (typeof profile !== "string" || !profile.trim() || profile.length > 256) {
    throw new TypeError("Invalid message storage profile");
  }
}

export function messageDatabaseName(profile: string): string {
  return `sovra-messages-profile:${profile}`;
}

export function sameMessage(left: LocalMessage, right: LocalMessage): boolean {
  return left.groupId === right.groupId && left.id === right.id && left.senderId === right.senderId &&
    left.time === right.time && left.threadId === right.threadId && left.text === right.text;
}

export function checkReceivedOperationId(operationId: string): void {
  if (typeof operationId !== "string" || !operationId.length || operationId.length > 256) {
    throw new TypeError("Invalid message delivery operation ID");
  }
}

export function prepareMessageBatch(messages: readonly LocalMessage[]): LocalMessage[] {
  const unique = new Map<string, LocalMessage>();
  for (const { groupId, id, senderId, time, threadId, text } of messages) {
    const message = { groupId, id, senderId, time, threadId, text };
    checkPosition(message);
    if (typeof groupId !== "string" || !groupId || typeof senderId !== "string" || !senderId ||
      typeof text !== "string" || (threadId !== null && typeof threadId !== "string")) {
      throw new TypeError("Invalid local message");
    }
    const key = JSON.stringify([groupId, id]);
    const previous = unique.get(key);
    if (previous && !sameMessage(previous, message)) throw new MessageStorageConflictError();
    unique.set(key, message);
  }
  return [...unique.values()];
}

export function comparePosition(left: MessagePosition, right: MessagePosition): number {
  return left.time - right.time || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0);
}

export function checkPosition({ time, id }: MessagePosition): void {
  if (!Number.isSafeInteger(time) || typeof id !== "string" || !id) throw new TypeError("Invalid message position");
}

export function checkQuery({ limit, before }: MessageQuery): void {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit >= 0xffffffff) {
    throw new RangeError("Invalid message page size");
  }
  if (before) checkPosition(before);
}

export function matchesQuery(message: LocalMessage, { text, threadId }: MessageQuery): boolean {
  return (threadId === undefined || message.threadId === threadId) &&
    (!text || message.text.toLowerCase().includes(text.toLowerCase()));
}

export function messagePage(messages: LocalMessage[], limit: number): MessagePage {
  if (messages.length <= limit) return { messages };
  const page = messages.slice(0, limit);
  const { time, id } = page[page.length - 1];
  return { messages: page, next: { time, id } };
}

export async function seal(key: CryptoKey, scope: string, value: unknown): Promise<SealedRecord> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encode = new TextEncoder();
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encode.encode(scope) },
    key,
    encode.encode(JSON.stringify(value)),
  );
  return { iv, ciphertext };
}

export async function unseal<T>(key: CryptoKey, scope: string, { iv, ciphertext }: SealedRecord): Promise<T> {
  const bytes = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(scope) }, key, ciphertext,
  );
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

export async function exportData(
  key: CryptoKey, profile: string, groupId: string, messages: LocalMessage[], reads: ReadPositions[],
  conflicts: LocalMessageConflict[] = [],
): Promise<EncryptedMessageExport> {
  const scope = JSON.stringify(["sovra-messages-export", 2, profile, groupId]);
  const payload = conflicts.length ? { messages, reads, conflicts } : { messages, reads };
  const { iv, ciphertext } = await seal(key, scope, payload);
  return { version: 2, iv: [...iv], ciphertext: [...new Uint8Array(ciphertext)] };
}
