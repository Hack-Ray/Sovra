export interface AuthApi {
  register(): Promise<string>;
  login(handle: string): Promise<{ token: string; expiresIn: number }>;
  checkSession(token: string): Promise<void>;
}

type AuthErrorCode = "cancelled" | "timeout" | "unsupported" | "unavailable" | "rejected" | "expired" | "limited";

export class AuthError extends Error {
  constructor(readonly code: AuthErrorCode) {
    super(code);
  }
}

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const requestTimeoutMs = 15_000;
const ceremonyTimeoutMs = 90_000;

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

async function request(path: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(path, {
      ...init,
      mode: "same-origin",
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      signal: AbortSignal.timeout(requestTimeoutMs),
    });
  } catch {
    throw new AuthError("unavailable");
  }
}

async function post(path: string, body?: object): Promise<Record<string, unknown>> {
  const response = await request(path, body === undefined ? { method: "POST" } : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  if (response.status === 429) throw new AuthError("limited");
  if (response.status === 400 || response.status === 401) throw new AuthError("rejected");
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

async function runCeremony(start: (signal: AbortSignal) => Promise<Credential | null>): Promise<PublicKeyCredentialJSON> {
  const signal = AbortSignal.timeout(ceremonyTimeoutMs);
  try {
    const credential = await start(signal);
    if (!(credential instanceof PublicKeyCredential)) throw new AuthError("cancelled");
    return credential.toJSON();
  } catch (error) {
    if (signal.aborted) throw new AuthError("timeout");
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

export const httpAuthApi: AuthApi = {
  async register() {
    const browser = credentialClass();
    const start = await post("/auth/register/start");
    const flow = readUuid(start.flow);
    const publicKey = parseOptions(start, (json) =>
      browser.parseCreationOptionsFromJSON(json as unknown as PublicKeyCredentialCreationOptionsJSON));
    const credential = await runCeremony((signal) => navigator.credentials.create({ signal, publicKey }));
    const result = await post("/auth/register/finish", { flow, credential });
    return readUuid(result.login);
  },

  async login(handle) {
    const browser = credentialClass();
    const start = await post("/auth/login/start", { login: handle });
    const flow = readUuid(start.flow);
    const publicKey = parseOptions(start, (json) =>
      browser.parseRequestOptionsFromJSON(json as unknown as PublicKeyCredentialRequestOptionsJSON));
    const credential = await runCeremony((signal) => navigator.credentials.get({ signal, publicKey }));
    const result = await post("/auth/login/finish", { flow, credential });
    const expiresIn = result.expires_in;
    if (typeof expiresIn !== "number" || !Number.isSafeInteger(expiresIn) || expiresIn <= 0 || expiresIn > 2_147_483) {
      throw new AuthError("unavailable");
    }
    return { token: readUuid(result.token), expiresIn };
  },

  async checkSession(token) {
    const response = await request("/auth/session", { headers: { Authorization: `Bearer ${token}` } });
    if (response.status === 401) throw new AuthError("expired");
    if (response.status !== 204) throw new AuthError("unavailable");
  },
};
