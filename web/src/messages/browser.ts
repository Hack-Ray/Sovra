import { IndexedDbMessageStore } from "./indexeddb";
import type { MessageStore } from "./store";

export const messageStorageEvents = new EventTarget();

export function openMessageStore(profile: string): MessageStore {
  return new IndexedDbMessageStore(profile, () => {
    messageStorageEvents.dispatchEvent(new Event("quota"));
  });
}
