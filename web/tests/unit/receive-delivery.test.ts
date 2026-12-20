import { describe, expect, it } from "vitest";
import { commitOperationPrefix, receiveOperationV2Prefix } from "../../src/crypto/operation-id";
import type { CryptoPort } from "../../src/crypto/port";
import { encodeReceivedDecryption, decodeReceivedDecryption } from "../../src/crypto/receive-result";
import { receiveDelivery, type GatewayDelivery } from "../../src/messages/browser";
import { MemoryMessageStore } from "../../src/messages/memory";

type Call = { name: string; id: string; bytes?: number[]; epochBound?: bigint };

function fakePort(plaintext: Uint8Array) {
  const calls: Call[] = [];
  const confirmed = new Set<string>();
  const results = new Map<string, Uint8Array>();
  const unused = () => Promise.reject(new Error("unused"));
  const port: CryptoPort = {
    keyPackage: unused,
    createGroup: unused,
    join: unused,
    encrypt: unused,
    decrypt: unused,
    createCommit: unused,
    pendingCommit: unused,
    close: () => {},
    async decryptReceived(id, ciphertext, epochBound) {
      calls.push({ name: "decryptReceived", id, bytes: Array.from(ciphertext), epochBound });
      results.set(id, encodeReceivedDecryption(plaintext));
    },
    async applyCommit(id, accepted) {
      calls.push({ name: "applyCommit", id, bytes: Array.from(accepted) });
      results.set(id, new Uint8Array());
      return new Uint8Array();
    },
    async recover() {
      return null;
    },
    async isConfirmed(id) {
      return confirmed.has(id);
    },
    async confirm(id) {
      calls.push({ name: "confirm", id });
      confirmed.add(id);
    },
    async confirmReceived(id, persist) {
      const result = results.get(id);
      if (result) await persist(decodeReceivedDecryption(result));
      calls.push({ name: "confirmReceived", id });
      confirmed.add(id);
    },
  };
  return { port, calls };
}

function delivery(kind: "handshake" | "application", id: string, epochBound = 3n): GatewayDelivery {
  return {
    seq: 7n,
    epochBound,
    envelope: { id, group: "group-1", sender: "device-2", kind, ciphertext: Uint8Array.of(1, 2, 3) },
  };
}

const text = new TextEncoder().encode(JSON.stringify({ version: 1, time: 1, threadId: null, text: "hi" }));

describe("receiveDelivery", () => {
  it("applies commits and never decrypts them as messages", async () => {
    const { port, calls } = fakePort(text);
    const store = new MemoryMessageStore("receiver");
    expect(await receiveDelivery(port, store, delivery("handshake", "c1"))).toBe("committed");
    expect(calls.map(({ name }) => name)).toEqual(["applyCommit", "confirm"]);
    expect(calls[0].id.startsWith(commitOperationPrefix)).toBe(true);
    expect(calls[0].bytes).toEqual([1, 2, 3]);
    expect(await store.unreadable("group-1")).toEqual([]);

    expect(await receiveDelivery(port, store, delivery("handshake", "c1"))).toBe("already-confirmed");
    expect(calls).toHaveLength(2);
  });

  it("passes the epoch bound to application decryption", async () => {
    const { port, calls } = fakePort(text);
    const store = new MemoryMessageStore("receiver");
    expect(await receiveDelivery(port, store, delivery("application", "m1", 5n))).toBe("stored");
    expect(calls[0]).toMatchObject({ name: "decryptReceived", epochBound: 5n, bytes: [1, 2, 3] });
    expect(calls[0].id.startsWith(receiveOperationV2Prefix)).toBe(true);
    expect(calls.some(({ name }) => name === "applyCommit")).toBe(false);
  });

  it("keeps the epoch bound out of stored unreadable records", async () => {
    const { port } = fakePort(new Uint8Array([0xff]));
    const store = new MemoryMessageStore("receiver");
    expect(await receiveDelivery(port, store, delivery("application", "bad", 9n))).toBe("unreadable");
    const records = await store.unreadable("group-1");
    expect(records).toHaveLength(1);
    expect(Object.keys(records[0]).sort()).toEqual(["bytes", "groupId", "operationId", "reason"]);
    expect(JSON.stringify(records[0], (_, value) => typeof value === "bigint" ? `${value}n` : value))
      .not.toContain("9n");
  });

  it("rejects unknown kinds before touching the crypto port", async () => {
    const { port, calls } = fakePort(text);
    const store = new MemoryMessageStore("receiver");
    const unknown = { ...delivery("application", "x"), envelope: { ...delivery("application", "x").envelope, kind: "other" } };
    await expect(receiveDelivery(port, store, unknown as unknown as GatewayDelivery)).rejects.toThrow(TypeError);
    expect(calls).toEqual([]);
  });
});
