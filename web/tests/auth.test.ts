import { afterEach, describe, expect, it, vi } from "vitest";
import { httpAuthApi } from "../src/auth";

const flow = "f31c73a0-00b0-4d4b-b93a-fed32f132799";
const login = "4b8eae30-dd51-42e9-9d82-95c180fa9a63";
const token = "f11583e1-b293-48d5-9c1e-02cb804a9858";
const publicKey = { challenge: "AQID" };
const credentialJson = { id: "BAUG", rawId: "BAUG", type: "public-key" };

class BrowserCredential {
  static parseCreationOptionsFromJSON = vi.fn(() => publicKey);
  static parseRequestOptionsFromJSON = vi.fn(() => publicKey);

  static isConditionalMediationAvailable = vi.fn(() => Promise.resolve(true));

  toJSON() {
    return credentialJson;
  }
}

function browser() {
  const fetch = vi.fn<typeof globalThis.fetch>();
  const credentials = {
    create: vi.fn().mockResolvedValue(new BrowserCredential()),
    get: vi.fn().mockResolvedValue(new BrowserCredential()),
  };
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("PublicKeyCredential", BrowserCredential);
  vi.stubGlobal("navigator", { credentials });
  vi.stubGlobal("fetch", fetch);
  return { credentials, fetch };
}

function challenge() {
  return Response.json({ flow, options: { publicKey } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Passkey HTTP adapter", () => {
  it("只向同源傳送註冊資料，並禁止快取、重新導向及傳送 Cookie", async () => {
    const { credentials, fetch } = browser();
    fetch.mockResolvedValueOnce(challenge()).mockResolvedValueOnce(Response.json({ login }, { status: 201 }));

    await expect(httpAuthApi.register()).resolves.toBe(login);
    expect(BrowserCredential.parseCreationOptionsFromJSON).toHaveBeenCalledWith(publicKey);
    expect(credentials.create).toHaveBeenCalledWith({ publicKey, signal: expect.any(AbortSignal) });
    expect(fetch).toHaveBeenNthCalledWith(1, "/auth/register/start", expect.objectContaining({
      method: "POST", mode: "same-origin", redirect: "error", cache: "no-store", credentials: "omit",
    }));
    expect(fetch).toHaveBeenNthCalledWith(2, "/auth/register/finish", expect.objectContaining({
      body: JSON.stringify({ flow, credential: credentialJson }),
    }));
  });

  it("只將公開登入代號送給登入端點，並以 Bearer 驗證工作階段", async () => {
    const { fetch } = browser();
    fetch.mockResolvedValueOnce(challenge())
      .mockResolvedValueOnce(Response.json({ token, expires_in: 900 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { status: 401 }));

    await expect(httpAuthApi.login({ handle: login })).resolves.toEqual({ token, expiresIn: 900 });
    expect(fetch).toHaveBeenNthCalledWith(1, "/auth/login/start", expect.objectContaining({ body: JSON.stringify({ login }) }));
    expect(fetch).toHaveBeenNthCalledWith(2, "/auth/login/finish", expect.objectContaining({ body: JSON.stringify({ flow, credential: credentialJson }) }));
    await expect(httpAuthApi.checkSession(token)).resolves.toBeUndefined();
    expect(fetch).toHaveBeenNthCalledWith(3, "/auth/session", expect.objectContaining({
      headers: { Authorization: `Bearer ${token}` }, cache: "no-store",
    }));
    await expect(httpAuthApi.checkSession(token)).rejects.toMatchObject({ code: "expired" });
  });

  it.each([["NotAllowedError", "cancelled"], ["TimeoutError", "timeout"]])(
    "驗證器中止時不送出 finish 請求（%s）", async (name, code) => {
      const { fetch, credentials } = browser();
      fetch.mockResolvedValueOnce(challenge());
      credentials.get.mockRejectedValueOnce(new DOMException("detail", name));
      await expect(httpAuthApi.login({ handle: login })).rejects.toMatchObject({ code });
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  it("沒有登入代號時要求可被發現的 Passkey，且不送出代號", async () => {
    const { fetch, credentials } = browser();
    fetch.mockResolvedValueOnce(challenge()).mockResolvedValueOnce(Response.json({ token, expires_in: 900 }));
    await expect(httpAuthApi.login()).resolves.toEqual({ token, expiresIn: 900 });
    expect(fetch).toHaveBeenNthCalledWith(1, "/auth/login/start", expect.objectContaining({ body: "{}" }));
    expect(credentials.get).toHaveBeenCalledWith({ publicKey, signal: expect.any(AbortSignal) });
  });

  it("自動填入以 conditional mediation 等待，停止後不送出 finish 請求", async () => {
    const { fetch, credentials } = browser();
    fetch.mockResolvedValueOnce(challenge());
    credentials.get.mockImplementationOnce(({ signal }: CredentialRequestOptions) => new Promise((_, reject) => {
      signal!.addEventListener("abort", () => reject(new DOMException("detail", "AbortError")));
    }));
    const stop = new AbortController();
    const picked = vi.fn();
    const login = httpAuthApi.login({ autofill: { signal: stop.signal, picked } });
    await vi.waitFor(() => expect(credentials.get).toHaveBeenCalledWith(
      expect.objectContaining({ mediation: "conditional" }),
    ));
    stop.abort();
    await expect(login).rejects.toMatchObject({ code: "cancelled" });
    expect(picked).not.toHaveBeenCalled();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("瀏覽器沒有自動填入能力時回報不可用", async () => {
    browser();
    await expect(httpAuthApi.autofillAvailable()).resolves.toBe(true);
    BrowserCredential.isConditionalMediationAvailable.mockResolvedValueOnce(false);
    await expect(httpAuthApi.autofillAvailable()).resolves.toBe(false);
    vi.stubGlobal("PublicKeyCredential", undefined);
    await expect(httpAuthApi.autofillAvailable()).resolves.toBe(false);
  });

  it("以工作階段列出、新增與移除 Passkey", async () => {
    const { fetch } = browser();
    const authorized = (method: string) => expect.objectContaining({
      method, credentials: "omit", headers: expect.objectContaining({ Authorization: `Bearer ${token}` }),
    });
    fetch.mockResolvedValueOnce(Response.json({ passkeys: [
      { id: login, created_at: null, current: true },
      { id: flow, created_at: 1_800_000_000, current: false },
    ] }));
    await expect(httpAuthApi.listPasskeys(token)).resolves.toEqual([
      { id: login, createdAt: null, current: true },
      { id: flow, createdAt: new Date(1_800_000_000_000), current: false },
    ]);
    expect(fetch).toHaveBeenLastCalledWith("/auth/passkeys", authorized("GET"));

    fetch.mockResolvedValueOnce(challenge()).mockResolvedValueOnce(new Response(null, { status: 201 }));
    await httpAuthApi.addPasskey(token);
    expect(fetch).toHaveBeenNthCalledWith(2, "/auth/passkeys/start", authorized("POST"));
    expect(fetch).toHaveBeenNthCalledWith(3, "/auth/passkeys/finish", authorized("POST"));

    fetch.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await httpAuthApi.removePasskey(token, flow);
    expect(fetch).toHaveBeenLastCalledWith(`/auth/passkeys/${flow}`, authorized("DELETE"));
  });

  it.each([[401, "expired"], [409, "conflict"], [429, "limited"], [503, "unavailable"]])(
    "管理 Passkey 時將 HTTP %i 回報為 %s", async (status, code) => {
      const { fetch } = browser();
      fetch.mockImplementation(() => Promise.resolve(new Response(null, { status })));
      await expect(httpAuthApi.listPasskeys(token)).rejects.toMatchObject({ code });
      await expect(httpAuthApi.addPasskey(token)).rejects.toMatchObject({ code });
      await expect(httpAuthApi.removePasskey(token, flow)).rejects.toMatchObject({ code });
    },
  );

  it("不支援 Passkey 時不向伺服器要求驗證", async () => {
    const { fetch } = browser();
    vi.stubGlobal("PublicKeyCredential", undefined);
    await expect(httpAuthApi.register()).rejects.toMatchObject({ code: "unsupported" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("遇到無效的工作階段有效期會回報伺服器錯誤", async () => {
    const { fetch } = browser();
    fetch.mockResolvedValueOnce(challenge()).mockResolvedValueOnce(Response.json({ token, expires_in: 0 }));
    await expect(httpAuthApi.login({ handle: login })).rejects.toMatchObject({ code: "unavailable" });
  });
});
