export type ReceivedDecryption =
  | { kind: "plaintext"; bytes: Uint8Array }
  | { kind: "unreadable" };

export function encodeReceivedDecryption(plaintext: Uint8Array | undefined): Uint8Array {
  if (plaintext === undefined) return Uint8Array.of(0);
  const encoded = new Uint8Array(plaintext.length + 1);
  encoded[0] = 1;
  encoded.set(plaintext, 1);
  return encoded;
}

export function decodeReceivedDecryption(encoded: Uint8Array): ReceivedDecryption {
  if (encoded[0] === 1) return { kind: "plaintext", bytes: encoded.slice(1) };
  if (encoded[0] === 0 && encoded.length === 1) return { kind: "unreadable" };
  throw new Error("Invalid received decryption");
}
