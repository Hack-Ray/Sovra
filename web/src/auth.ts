export interface Passkey {
  id: string;
  createdAt: Date | null;
  current: boolean;
}

export interface LoginOptions {
  /** A login handle kept by this browser. Without it any discoverable passkey works. */
  handle?: string | null;
  /** Offer passkeys through browser autofill until one is picked or the signal aborts. */
  autofill?: { signal: AbortSignal; picked: () => void };
}

export interface AuthApi {
  register(): Promise<string>;
  login(options?: LoginOptions): Promise<{ token: string; expiresIn: number }>;
  autofillAvailable(): Promise<boolean>;
  checkSession(token: string): Promise<void>;
  listPasskeys(token: string): Promise<Passkey[]>;
  addPasskey(token: string): Promise<void>;
  removePasskey(token: string, id: string): Promise<void>;
}

type AuthErrorCode = "cancelled" | "timeout" | "unsupported" | "unavailable" | "rejected" | "expired" | "limited" | "conflict";

export class AuthError extends Error {
  constructor(readonly code: AuthErrorCode) {
    super(code);
  }
}

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const requestTimeoutMs = 15_000;
const ceremonyTimeoutMs = 90_000;
// Autofill waits for the user, so it renews its challenge before the server's two minutes end.
const autofillTimeoutMs = 105_000;

function readUuid(value: unknown): string {
  if (typeof value !== "string" || !uuid.test(value)) {
    throw new AuthError("unavailable");
  }
  return value;
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new AuthError("unavailable");
  }
  return value as Record<string, unknown>;
}

function withTimeout(milliseconds: number, signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(milliseconds);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

async function request(path: string, init: RequestInit, signal?: AbortSignal): Promise<Response> {
  try {
    return await fetch(path, {
      ...init,
      mode: "same-origin",
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      signal: withTimeout(requestTimeoutMs, signal),
    });
  } catch {
    throw new AuthError("unavailable");
  }
}

interface Call {
  method?: string;
  body?: object;
  token?: string;
  signal?: AbortSignal;
}

async function call(path: string, { method = "POST", body, token, signal }: Call = {}): Promise<Response> {
  const headers = {
    ...(body && { "Content-Type": "application/json" }),
    ...(token && { Authorization: `Bearer ${token}` }),
  };
  const response = await request(path, { method, headers, ...(body && { body: JSON.stringify(body) }) }, signal);

  if (response.status === 429) throw new AuthError("limited");
  if (response.status === 409) throw new AuthError("conflict");
  if (response.status === 401) throw new AuthError(token ? "expired" : "rejected");
  if (response.status === 400) throw new AuthError("rejected");
  return response;
}

async function callForJson(path: string, options?: Call): Promise<Record<string, unknown>> {
  const response = await call(path, options);
  if (!response.ok) throw new AuthError("unavailable");
  try {
    return record(await response.json());
  } catch {
    throw new AuthError("unavailable");
  }
}

function credentialClass() {
  if (!globalThis.isSecureContext || !navigator.credentials ||
      typeof PublicKeyCredential !== "function" ||
      typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function" ||
      typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function" ||
      typeof PublicKeyCredential.prototype.toJSON !== "function") {
    throw new AuthError("unsupported");
  }
  return PublicKeyCredential;
}

function parseOptions<T>(response: Record<string, unknown>, parse: (json: Record<string, unknown>) => T): T {
  try {
    return parse(record(record(response.options).publicKey));
  } catch {
    throw new AuthError("unavailable");
  }
}

async function runCeremony(
  start: (signal: AbortSignal) => Promise<Credential | null>,
  timeoutMs = ceremonyTimeoutMs,
  stop?: AbortSignal,
): Promise<PublicKeyCredentialJSON> {
  const signal = withTimeout(timeoutMs, stop);
  try {
    const credential = await start(signal);
    if (!(credential instanceof PublicKeyCredential)) throw new AuthError("cancelled");
    return credential.toJSON();
  } catch (error) {
    if (signal.aborted) throw new AuthError(stop?.aborted ? "cancelled" : "timeout");
    if (error instanceof AuthError) throw error;
    if (error instanceof DOMException) {
      switch (error.name) {
        case "TimeoutError": throw new AuthError("timeout");
        case "AbortError":
        case "NotAllowedError": throw new AuthError("cancelled");
        case "NotSupportedError": throw new AuthError("unsupported");
        case "InvalidStateError": throw new AuthError("rejected");
      }
    }
    throw new AuthError("unavailable");
  }
}

async function createPasskey(start: Record<string, unknown>) {
  const browser = credentialClass();
  const flow = readUuid(start.flow);
  const publicKey = parseOptions(start, (json) =>
    browser.parseCreationOptionsFromJSON(json as unknown as PublicKeyCredentialCreationOptionsJSON));
  const credential = await runCeremony((signal) => navigator.credentials.create({ signal, publicKey }));
  return { flow, credential };
}

function readPasskey(value: unknown): Passkey {
  const { id, created_at: createdAt, current } = record(value);
  if (typeof current !== "boolean" || (createdAt !== null && !Number.isSafeInteger(createdAt))) {
    throw new AuthError("unavailable");
  }
  return {
    id: readUuid(id),
    createdAt: createdAt === null ? null : new Date((createdAt as number) * 1000),
    current,
  };
}

export const httpAuthApi: AuthApi = {
  async register() {
    credentialClass();
    const body = await createPasskey(await callForJson("/auth/register/start"));
    const result = await callForJson("/auth/register/finish", { body });
    return readUuid(result.login);
  },

  async login({ handle, autofill } = {}) {
    const browser = credentialClass();
    const start = await callForJson("/auth/login/start", {
      body: handle ? { login: handle } : {},
      signal: autofill?.signal,
    });
    const flow = readUuid(start.flow);
    const publicKey = parseOptions(start, (json) =>
      browser.parseRequestOptionsFromJSON(json as unknown as PublicKeyCredentialRequestOptionsJSON));
    const credential = autofill
      ? await runCeremony(
          (signal) => navigator.credentials.get({ signal, publicKey, mediation: "conditional" }),
          autofillTimeoutMs,
          autofill.signal,
        )
      : await runCeremony((signal) => navigator.credentials.get({ signal, publicKey }));
    autofill?.picked();
    const result = await callForJson("/auth/login/finish", { body: { flow, credential } });
    const expiresIn = result.expires_in;
    if (typeof expiresIn !== "number" || !Number.isSafeInteger(expiresIn) || expiresIn <= 0 || expiresIn > 2_147_483) {
      throw new AuthError("unavailable");
    }
    return { token: readUuid(result.token), expiresIn };
  },

  async autofillAvailable() {
    try {
      return await credentialClass().isConditionalMediationAvailable();
    } catch {
      return false;
    }
  },

  async checkSession(token) {
    const response = await request("/auth/session", { headers: { Authorization: `Bearer ${token}` } });
    if (response.status === 401) throw new AuthError("expired");
    if (response.status !== 204) throw new AuthError("unavailable");
  },

  async listPasskeys(token) {
    const { passkeys } = await callForJson("/auth/passkeys", { method: "GET", token });
    if (!Array.isArray(passkeys)) throw new AuthError("unavailable");
    return passkeys.map(readPasskey);
  },

  async addPasskey(token) {
    credentialClass();
    const body = await createPasskey(await callForJson("/auth/passkeys/start", { token }));
    const response = await call("/auth/passkeys/finish", { body, token });
    if (response.status !== 201) throw new AuthError("unavailable");
  },

  async removePasskey(token, id) {
    const response = await call(`/auth/passkeys/${readUuid(id)}`, { method: "DELETE", token });
    // 404 means it is already gone.
    if (response.status !== 204 && response.status !== 404) throw new AuthError("unavailable");
  },
};
