<script lang="ts">
  import { onMount, tick, untrack } from "svelte";
  import { AuthError, httpAuthApi, type AuthApi } from "./auth";
  import Chat from "./chat/Chat.svelte";
  import { createChatModel } from "./chat/model";
  import { InMemoryTransport } from "./chat/transport";
  import Login from "./Login.svelte";
  import { readLoginHandle, saveLoginHandle } from "./login-store";
  import Passkeys from "./Passkeys.svelte";
  import { messageStorageEvents } from "./messages/browser";
  import { routeFromHash, routes } from "./routes";
  import { applyTheme, parseTheme, saveTheme, type ThemePreference } from "./theme";

  interface Props {
    initialTheme: ThemePreference;
    systemTheme: MediaQueryList;
    auth?: AuthApi;
  }

  type Session = Awaited<ReturnType<AuthApi["login"]>>;
  type Feedback = { role: "alert" | "status"; text: string };

  const { initialTheme, systemTheme, auth = httpAuthApi }: Props = $props();
  const errorMessages: Record<AuthError["code"], string> = {
    cancelled: "Passkey 驗證已取消，你可以重試。",
    timeout: "Passkey 驗證已逾時，請重試。",
    unsupported: "此裝置或瀏覽器不支援 Passkey。",
    unavailable: "伺服器暫時無法使用，請稍後重試。",
    rejected: "無法驗證這把 Passkey，請選擇原先註冊的 Passkey 後重試。",
    expired: "工作階段已過期，請重新登入。",
    limited: "驗證次數過多，請稍後重試。",
    conflict: "目前無法變更 Passkey，請重新整理後重試。",
  };
  let theme = $state(untrack(() => initialTheme));
  let route = $state(routeFromHash(window.location.hash));
  let heading: HTMLHeadingElement;
  let handle = $state<string | null>(null);
  let phase = $state<"loading" | "ready" | "busy">("loading");
  let handleStorage = $state(false);
  let autofillOffered = $state(false);
  let autofillPaused = $state(false);
  let stopAutofill = new AbortController();
  let autofillDone = Promise.resolve();
  let feedback = $state<Feedback | null>(null);
  let messageStorageFull = $state(false);
  let messageStorageConflict = $state(false);
  let unreadableMessage = $state(false);
  let session = $state.raw<Session | null>(null);
  let sessionStatus = $state<"checking" | "verified" | "unavailable">("checking");
  let sessionTimer: number | undefined;
  let checkSequence = 0;
  const isLogin = $derived(route.hash === "#/login");
  const isSettings = $derived(route.hash === "#/settings");
  const isChat = $derived(route.hash === "#/chats" || route.hash === "#/chat");
  const wantsAutofill = $derived(isLogin && session === null && phase !== "loading" && !autofillPaused);
  const scenario = import.meta.env.MODE === "e2e" ? new URLSearchParams(window.location.search) : null;
  const chat = createChatModel(
    new InMemoryTransport({ failFirst: scenario?.get("chat") === "retry" }),
    scenario?.get("chat") === "history" ? 1000 : undefined,
  );

  function openChatDetail() {
    window.location.hash = "#/chat";
  }

  function openChatList() {
    window.location.hash = "#/chats";
  }

  function updateTitle() {
    document.title = `${route.label} · Sovra`;
  }

  async function navigate() {
    route = routeFromHash(window.location.hash);
    updateTitle();
    await tick();
    heading.focus();
    if (isChat && session !== null) void checkSession(session);
  }

  function alert(text: string) {
    feedback = { role: "alert", text };
  }

  function failureText(error: unknown) {
    return error instanceof AuthError ? errorMessages[error.code] : errorMessages.unavailable;
  }

  function authFailure(error: unknown) {
    alert(failureText(error));
  }

  function startSession(current: Session) {
    session = current;
    feedback = null;
    sessionTimer = window.setTimeout(() => expireSession(current), current.expiresIn * 1000);
    if (route.hash === "#/chats") void checkSession(current);
    else window.location.hash = "#/chats";
  }

  function expireSession(current: Session, reason = errorMessages.expired) {
    if (current !== session) return;
    window.clearTimeout(sessionTimer);
    session = null;
    alert(reason);
    if (!isLogin) window.location.replace("#/login");
  }

  async function checkSession(current: Session) {
    const sequence = ++checkSequence;
    sessionStatus = "checking";
    try {
      await auth.checkSession(current.token);
      if (session === current && sequence === checkSequence) sessionStatus = "verified";
    } catch (error) {
      if (error instanceof AuthError && error.code === "expired") {
        expireSession(current);
      } else if (session === current && sequence === checkSequence) {
        sessionStatus = "unavailable";
      }
    }
  }

  async function loadHandle() {
    try {
      handle = await readLoginHandle();
      handleStorage = true;
    } catch {
      alert("無法使用本機儲存空間，因此無法註冊。你仍可用既有的 Passkey 登入。");
    } finally {
      phase = "ready";
    }
  }

  async function registerWithFreshHandle() {
    handle = await readLoginHandle();
    if (handle !== null) {
      feedback = { role: "status", text: "此瀏覽器已有登入代號，請使用 Passkey 登入。" };
      return;
    }

    handle = await auth.register();
    try {
      await saveLoginHandle(handle);
      feedback = { role: "status", text: "Passkey 已註冊，現在可以登入。" };
    } catch (error) {
      if (error instanceof DOMException && error.name === "ConstraintError") {
        handle = await readLoginHandle();
        alert("另一個分頁已保留登入代號，請使用先前註冊的 Passkey 登入。");
      } else {
        alert("Passkey 已註冊，但無法保留登入代號。請保留此頁並登入。");
      }
    }
  }

  function whenVisible(signal: AbortSignal) {
    return new Promise<void>((resolve) => {
      function check() {
        if (!signal.aborted && document.visibilityState !== "visible") return;
        document.removeEventListener("visibilitychange", check);
        signal.removeEventListener("abort", check);
        resolve();
      }
      document.addEventListener("visibilitychange", check);
      signal.addEventListener("abort", check);
      check();
    });
  }

  /** Keeps passkeys on offer in browser autofill. Failures before a pick only leave the buttons. */
  async function offerAutofill(signal: AbortSignal) {
    if (!(await auth.autofillAvailable())) return;
    let picked = false;
    try {
      while (!signal.aborted) {
        await whenVisible(signal);
        if (signal.aborted) return;
        autofillOffered = true;
        try {
          startSession(await auth.login({ autofill: { signal, picked() {
            picked = true;
            phase = "busy";
            feedback = null;
          } } }));
          return;
        } catch (error) {
          if (picked) authFailure(error);
          if (picked || !(error instanceof AuthError) || error.code !== "timeout") return;
        }
      }
    } finally {
      autofillOffered = false;
      if (picked) phase = "ready";
    }
  }

  // The browser runs one passkey request at a time, so a button replaces autofill.
  async function runCeremony(ceremony: () => Promise<void>) {
    phase = "busy";
    feedback = null;
    autofillPaused = true;
    try {
      stopAutofill.abort();
      await autofillDone;
      await ceremony();
    } catch (error) {
      authFailure(error);
    } finally {
      phase = "ready";
      autofillPaused = false;
    }
  }

  async function register() {
    if (phase !== "ready" || !handleStorage || handle !== null) return;
    await runCeremony(async () => {
      if (navigator.locks) {
        await navigator.locks.request("sovra-passkey-registration", { ifAvailable: true }, async (lock) => {
          if (lock) await registerWithFreshHandle();
          else alert("其他分頁正在設定 Passkey，請稍後重試。");
        });
      } else {
        await registerWithFreshHandle();
      }
    });
  }

  async function signIn(withHandle: string | null) {
    if (phase !== "ready" || session !== null) return;
    await runCeremony(async () => startSession(await auth.login({ handle: withHandle })));
  }

  $effect(() => {
    if (!wantsAutofill) return;
    const stop = new AbortController();
    stopAutofill = stop;
    autofillDone = offerAutofill(stop.signal);
    return () => stop.abort();
  });

  function changeTheme(event: Event & { currentTarget: HTMLSelectElement }) {
    theme = parseTheme(event.currentTarget.value);
    applyTheme(theme, systemTheme.matches);
    saveTheme(theme);
  }

  onMount(() => {
    updateTitle();
    void loadHandle();
    function syncSystemTheme() {
      applyTheme(theme, systemTheme.matches);
    }

    syncSystemTheme();
    systemTheme.addEventListener("change", syncSystemTheme);
    window.addEventListener("hashchange", navigate);
    function showStorageNotice() {
      messageStorageFull = true;
    }
    messageStorageEvents.addEventListener("quota", showStorageNotice);
    function showConflictNotice() {
      messageStorageConflict = true;
    }
    messageStorageEvents.addEventListener("conflict", showConflictNotice);
    function showUnreadableNotice() {
      unreadableMessage = true;
    }
    messageStorageEvents.addEventListener("unreadable", showUnreadableNotice);

    return () => {
      systemTheme.removeEventListener("change", syncSystemTheme);
      window.removeEventListener("hashchange", navigate);
      messageStorageEvents.removeEventListener("quota", showStorageNotice);
      messageStorageEvents.removeEventListener("conflict", showConflictNotice);
      messageStorageEvents.removeEventListener("unreadable", showUnreadableNotice);
      window.clearTimeout(sessionTimer);
    };
  });
</script>

<div class="shell" class:login-route={isLogin} class:chat-route={isChat}>
  <div class="sidebar">
    <header class="brand">
      <svg
        aria-hidden="true"
        viewBox="0 0 28 28"
        fill="none"
        stroke="currentColor"
        stroke-width="2.2"
        stroke-linecap="round"
        stroke-linejoin="round"
      >
        <path d="M14 3.5l9 3.6v6.2c0 5.4-3.8 9.6-9 11.2-5.2-1.6-9-5.8-9-11.2V7.1z" />
        <path d="M17.4 10.6c-.7-1-2-1.6-3.4-1.6-1.9 0-3.3 1-3.3 2.5 0 3.4 6.7 2 6.7 5.3 0 1.5-1.5 2.6-3.4 2.6-1.5 0-2.8-.6-3.5-1.6" />
      </svg>
      <span>Sovra</span>
    </header>

    <nav aria-label="主選單" class="navigation">
      {#each routes as link (link.hash)}
        <a href={link.hash} aria-current={route.hash === link.hash ? "page" : undefined}>
          {link.label}
        </a>
      {/each}
    </nav>

    <div class="appearance">
      <label for="theme">外觀</label>
      <select id="theme" value={theme} onchange={changeTheme}>
        <option value="system">跟隨系統</option>
        <option value="light">淺色</option>
        <option value="dark">深色</option>
      </select>
    </div>
  </div>

  <main>
    <h1 tabindex="-1" bind:this={heading}>{route.label}</h1>
    {#if messageStorageFull}
      <p class="session-status" role="alert">本機訊息儲存空間不足。已儲存的訊息已保留，請釋出空間後重試。</p>
    {/if}
    {#if messageStorageConflict}
      <p class="session-status" role="alert">有訊息使用了重複的 ID。原訊息已保留，衝突的訊息已另存於此裝置。</p>
    {/if}
    {#if unreadableMessage}
      <p class="session-status" role="alert">有訊息無法讀取。原始資料已加密保留在此裝置。</p>
    {/if}
    {#if isLogin}
      <Login
        ready={phase === "ready"}
        canRegister={phase === "ready" && handleStorage && handle === null}
        busy={phase === "busy" || phase === "loading"}
        autofill={autofillOffered}
        hasHandle={handle !== null}
        signedIn={session !== null}
        {feedback}
        {register}
        signIn={() => signIn(handle)}
        signInWithOther={() => signIn(null)}
      />
    {:else if isSettings}
      {#if session !== null}
        {@const current = session}
        <Passkeys
          {auth}
          token={current.token}
          {failureText}
          expire={(reason) => expireSession(current, reason)}
        />
      {:else}
        <p class="session-status">登入後可在這裡管理 Passkey。</p>
      {/if}
    {:else if isChat}
      {#if session !== null}
        <p class="session-status" role="status">
          {sessionStatus === "verified" ? "已登入" : sessionStatus === "checking" ? "正在確認登入狀態" : "暫時無法確認登入狀態。"}
        </p>
      {/if}
      <Chat model={chat} mode={route.hash === "#/chats" ? "list" : "detail"} openDetail={openChatDetail} openList={openChatList} />
    {/if}
  </main>
</div>
