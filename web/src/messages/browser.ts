import { commitOperationPrefix, receiveOperationV2Prefix } from "../crypto/operation-id";
import type { CryptoPort } from "../crypto/port";
import { IndexedDbMessageStore } from "./indexeddb";
import type { LocalMessage, MessageStore } from "./store";

export const messageStorageEvents = new EventTarget();

export function openMessageStore(profile: string): MessageStore {
  return new IndexedDbMessageStore(profile, () => {
    messageStorageEvents.dispatchEvent(new Event("quota"));
  });
}

export interface MessageDelivery extends Pick<LocalMessage, "groupId" | "id" | "senderId"> {
  seq: bigint;
  ciphertext: Uint8Array;
  /** The latest epoch the sequencer had accepted when the log covered `seq`. */
  epochBound: bigint;
}

type DeliveryIdentity = Omit<MessageDelivery, "epochBound">;

type TextMessage = Pick<LocalMessage, "time" | "threadId" | "text">;

function isTextMessage(value: Partial<TextMessage>): value is TextMessage {
  return Number.isSafeInteger(value.time) && (value.threadId === null || typeof value.threadId === "string") &&
    typeof value.text === "string";
}

/** Encode application data before passing it to MLS for encryption. */
export function encodeTextMessage(message: TextMessage): Uint8Array {
  if (!isTextMessage(message)) throw new TypeError("Invalid text message");
  const { time, threadId, text } = message;
  return new TextEncoder().encode(JSON.stringify({ version: 1, time, threadId, text }));
}

function decodeTextMessage(bytes: Uint8Array): TextMessage | undefined {
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    if (!value || typeof value !== "object") return;
    const message = value as Partial<TextMessage> & { version?: unknown };
    if (message.version === 1 && isTextMessage(message)) {
      const { time, threadId, text } = message;
      return { time, threadId, text };
    }
  } catch {
    // A malformed application payload is retained in the encrypted local store.
  }
}

async function deliveryDigest(delivery: DeliveryIdentity): Promise<string> {
  const { groupId, seq, id, senderId, ciphertext } = delivery;
  if (typeof seq !== "bigint" || seq < 1n || seq > 0xffff_ffff_ffff_ffffn ||
      typeof groupId !== "string" || !groupId || typeof id !== "string" || !id ||
      typeof senderId !== "string" || !senderId) {
    throw new TypeError("Invalid message delivery");
  }
  const header = new TextEncoder().encode(JSON.stringify([groupId, seq.toString(), id, senderId]));
  const input = new Uint8Array(header.length + 1 + ciphertext.length);
  input.set(header);
  input.set(ciphertext, header.length + 1);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function receiveOperationId(delivery: DeliveryIdentity): Promise<string> {
  return receiveOperationV2Prefix + await deliveryDigest(delivery);
}

export async function commitOperationId(delivery: DeliveryIdentity): Promise<string> {
  return commitOperationPrefix + await deliveryDigest(delivery);
}

/** Resolving marks this delivery ready for the caller to acknowledge. */
export async function receiveMessage(
  port: CryptoPort,
  store: MessageStore,
  delivery: MessageDelivery,
): Promise<"stored" | "conflict" | "unreadable" | "already-confirmed"> {
  const { groupId, seq, id, senderId, epochBound } = delivery;
  const ciphertext = new Uint8Array(delivery.ciphertext);
  const operationId = await receiveOperationId({ groupId, seq, id, senderId, ciphertext });
  if (await port.isConfirmed(operationId)) return "already-confirmed";
  try {
    await port.decryptReceived(operationId, ciphertext, epochBound);
  } catch (error) {
    if (await port.isConfirmed(operationId)) return "already-confirmed";
    throw error;
  }

  let outcome: "stored" | "conflict" | "unreadable" | "already-confirmed" = "already-confirmed";
  await port.confirmReceived(operationId, async (result) => {
    const message = result.kind === "plaintext" ? decodeTextMessage(result.bytes) : undefined;
    if (message) {
      outcome = await store.putReceived(operationId, { groupId, id, senderId, ...message });
      if (outcome === "conflict") messageStorageEvents.dispatchEvent(new Event("conflict"));
      return;
    }
    const record = result.kind === "plaintext"
      ? { reason: "format" as const, bytes: result.bytes }
      : { reason: "mls" as const, bytes: ciphertext };
    await store.putUnreadable({ groupId, operationId, ...record });
    outcome = "unreadable";
    messageStorageEvents.dispatchEvent(new Event("unreadable"));
  });
  return outcome;
}

/** A gateway `deliver` frame (docs/gateway.md). */
export interface GatewayDelivery {
  seq: bigint;
  epochBound: bigint;
  envelope: {
    id: string;
    group: string;
    sender: string;
    kind: "handshake" | "application";
    ciphertext: Uint8Array;
  };
}

/**
 * Route a delivery by envelope kind: commits go to `applyCommit`, application
 * messages to `receiveMessage`. Resolving marks it ready to acknowledge.
 */
export async function receiveDelivery(
  port: CryptoPort,
  store: MessageStore,
  delivery: GatewayDelivery,
): Promise<"committed" | "stored" | "conflict" | "unreadable" | "already-confirmed"> {
  const { seq, epochBound, envelope } = delivery;
  const message = {
    groupId: envelope.group, seq, id: envelope.id, senderId: envelope.sender, ciphertext: envelope.ciphertext,
  };
  switch (envelope.kind) {
    case "application":
      return receiveMessage(port, store, { ...message, epochBound });
    case "handshake": {
      const ciphertext = new Uint8Array(envelope.ciphertext);
      const operationId = await commitOperationId({ ...message, ciphertext });
      if (await port.isConfirmed(operationId)) return "already-confirmed";
      await port.applyCommit(operationId, ciphertext);
      await port.confirm(operationId);
      return "committed";
    }
    default:
      throw new TypeError("Invalid delivery kind");
  }
}
