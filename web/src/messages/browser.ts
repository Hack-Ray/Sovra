import { IndexedDbMessageStore } from "./indexeddb";
import type { MessageStore } from "./store";

export const messageStorageEvents = new EventTarget();

export const messageStore: MessageStore = new IndexedDbMessageStore(() => {
  messageStorageEvents.dispatchEvent(new Event("quota"));
});
