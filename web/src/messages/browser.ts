import { receiveOperationPrefix } from "../crypto/operation-id";
import type { CryptoPort } from "../crypto/port";
import { IndexedDbMessageStore } from "./indexeddb";
import type { LocalMessage, MessageStore } from "./store";

export const messageStorageEvents = new EventTarget();

export function openMessageStore(profile: string): MessageStore {
  return new IndexedDbMessageStore(profile, () => {
    messageStorageEvents.dispatchEvent(new Event("quota"));
  });
}

export interface MessageDelivery extends Omit<LocalMessage, "text"> {
  seq: bigint;
  ciphertext: Uint8Array;
}

export async function receiveOperationId(delivery: MessageDelivery): Promise<string> {
  const { groupId, seq, id, senderId, time, threadId, ciphertext } = delivery;
  if (typeof seq !== "bigint" || seq < 1n || seq > 0xffff_ffff_ffff_ffffn ||
      typeof groupId !== "string" || !groupId || typeof id !== "string" || !id ||
      typeof senderId !== "string" || !senderId || !Number.isSafeInteger(time) ||
      (threadId !== null && typeof threadId !== "string")) {
    throw new TypeError("Invalid message delivery");
  }
  const header = new TextEncoder().encode(JSON.stringify([groupId, seq.toString(), id, senderId, time, threadId]));
  const input = new Uint8Array(header.length + 1 + ciphertext.length);
  input.set(header);
  input.set(ciphertext, header.length + 1);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return receiveOperationPrefix + Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Resolving marks this delivery ready for the caller to acknowledge. */
export async function receiveMessage(
  port: CryptoPort,
  store: MessageStore,
  delivery: MessageDelivery,
): Promise<"stored" | "conflict" | "already-confirmed"> {
  const { groupId, seq, id, senderId, time, threadId } = delivery;
  const ciphertext = new Uint8Array(delivery.ciphertext);
  const operationId = await receiveOperationId({ groupId, seq, id, senderId, time, threadId, ciphertext });
  if (await port.isConfirmed(operationId)) return "already-confirmed";
  try {
    await port.decrypt(operationId, ciphertext);
  } catch (error) {
    if (await port.isConfirmed(operationId)) return "already-confirmed";
    throw error;
  }

  let outcome: "stored" | "conflict" | "already-confirmed" = "already-confirmed";
  await port.confirm(operationId, async (plaintext) => {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
    outcome = await store.putReceived(operationId, { groupId, id, senderId, time, threadId, text });
    if (outcome === "conflict") messageStorageEvents.dispatchEvent(new Event("conflict"));
  });
  return outcome;
}
