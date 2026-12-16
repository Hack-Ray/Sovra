export interface MessagePosition {
  time: number;
  id: string;
}

export interface LocalMessage extends MessagePosition {
  groupId: string;
  senderId: string;
  text: string;
  threadId: string | null;
}

export interface LocalMessageConflict {
  operationId: string;
  message: LocalMessage;
}

export interface UnreadableDelivery {
  groupId: string;
  operationId: string;
  reason: "format" | "mls";
  bytes: Uint8Array;
}

export type ReceivedMessageDisposition = "stored" | "conflict";

export interface MessagePage {
  messages: LocalMessage[];
  next?: MessagePosition;
}

export interface MessageQuery {
  limit: number;
  before?: MessagePosition;
  text?: string;
  threadId?: string | null;
}

export interface LocalReadPosition extends MessagePosition {
  threadId: string | null;
}

export interface EncryptedMessageExport {
  version: 2;
  iv: number[];
  ciphertext: number[];
}

export class MessageStorageConflictError extends Error {
  constructor() {
    super("Message ID already belongs to a different message");
    this.name = "MessageStorageConflictError";
  }
}

export interface MessageStore {
  put(messages: readonly LocalMessage[]): Promise<void>;
  putReceived(operationId: string, message: LocalMessage): Promise<ReceivedMessageDisposition>;
  conflicts(groupId: string): Promise<LocalMessageConflict[]>;
  putUnreadable(record: UnreadableDelivery): Promise<void>;
  unreadable(groupId: string): Promise<UnreadableDelivery[]>;
  page(groupId: string, query: MessageQuery): Promise<MessagePage>;
  readPosition(groupId: string, threadId: string | null): Promise<MessagePosition | null>;
  markRead(groupId: string, position: LocalReadPosition): Promise<void>;
  clearGroup(groupId: string): Promise<void>;
  clear(): Promise<void>;
  exportEncrypted(groupId: string, backupKey: CryptoKey): Promise<EncryptedMessageExport>;
}

export class MessageStorageQuotaError extends Error {
  constructor() {
    super("Local message storage is full");
    this.name = "MessageStorageQuotaError";
  }
}
