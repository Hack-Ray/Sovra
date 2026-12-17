// Endpoints only. A departing member can retain the entire old exporter.
// Replace this fixture with the MLS epoch's export_secret(label, context, length).
export async function fixtureExporter() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const root = await crypto.subtle.importKey("raw", seed, "HKDF", false, ["deriveBits"]);
  seed.fill(0);
  return async (label, context, length) => {
    const bits = await crypto.subtle.deriveBits({
      name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode(label), info: context,
    }, root, length * 8);
    return new Uint8Array(bits);
  };
}

export async function trackKey(exportSecret, publisher, track) {
  // A fresh public instance nonce isolates a rebuilt sender at the same KID.
  const context = crypto.getRandomValues(new Uint8Array(18));
  context.set([publisher, track]);
  const keyId = publisher * 4 + track + 1;
  return { keyId, context, key: await deriveKey(exportSecret, context) };
}

export const deriveKey = (exportSecret, context) =>
  exportSecret("Sovra/calls-sframe/experimental/v1", context, 32);
