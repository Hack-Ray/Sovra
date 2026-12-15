import type {
  EncryptedMessageExport, LocalMessage, LocalReadPosition, MessagePage, MessagePosition, MessageQuery,
} from "./store";

export interface SealedRecord {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

export interface ReadPositions {
  groupId: string;
  positions: LocalReadPosition[];
}

export function comparePosition(left: MessagePosition, right: MessagePosition): number {
  return left.time - right.time || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0);
}

export function checkPosition({ time, id }: MessagePosition): void {
  if (!Number.isSafeInteger(time) || !id) throw new TypeError("Invalid message position");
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
  key: CryptoKey, messages: LocalMessage[], reads: ReadPositions[],
): Promise<EncryptedMessageExport> {
  const { iv, ciphertext } = await seal(key, "sovra-messages-export-v1", { messages, reads });
  return { version: 1, iv: [...iv], ciphertext: [...new Uint8Array(ciphertext)] };
}
