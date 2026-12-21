<script lang="ts">
  import { onMount } from "svelte";
  import { AuthError, type AuthApi, type Passkey } from "./auth";

  interface Props {
    auth: AuthApi;
    token: string;
    failureText: (error: unknown) => string;
    expire: (reason?: string) => void;
  }

  const { auth, token, failureText, expire }: Props = $props();
  let passkeys = $state<Passkey[]>([]);
  let busy = $state(true);
  let confirming = $state<string | null>(null);
  let feedback = $state<{ role: "alert" | "status"; text: string } | null>(null);

  function describe(passkey: Passkey) {
    return passkey.createdAt === null
      ? "建立時間未記錄"
      : `建立於 ${passkey.createdAt.toLocaleString("zh-TW", { dateStyle: "medium", timeStyle: "short" })}`;
  }

  async function run(action: () => Promise<void>, messages: Partial<Record<AuthError["code"], string>> = {}) {
    busy = true;
    feedback = null;
    try {
      await action();
    } catch (error) {
      if (error instanceof AuthError && error.code === "expired") return expire();
      const text = error instanceof AuthError ? messages[error.code] : undefined;
      feedback = { role: "alert", text: text ?? failureText(error) };
    } finally {
      busy = false;
    }
  }

  async function load() {
    passkeys = await auth.listPasskeys(token);
  }

  function add() {
    confirming = null;
    return run(async () => {
      await auth.addPasskey(token);
      await load();
      feedback = { role: "status", text: "已新增 Passkey。" };
    }, {
      conflict: "已達 Passkey 數量上限，請先移除不用的 Passkey。",
      rejected: "無法新增。這個驗證器可能已有此帳號的 Passkey，請改用其他裝置或安全金鑰。",
    });
  }

  function remove(passkey: Passkey) {
    confirming = null;
    return run(async () => {
      await auth.removePasskey(token, passkey.id);
      if (passkey.current) return expire("已移除登入時使用的 Passkey，請用其他 Passkey 重新登入。");
      await load();
      feedback = { role: "status", text: "已移除 Passkey，以它登入的工作階段也已結束。" };
    }, { conflict: "帳號至少要保留一把 Passkey。" });
  }

  onMount(() => { void run(load); });
</script>

<section aria-labelledby="passkeys-title" aria-busy={busy}>
  <h2 id="passkeys-title">Passkey</h2>
  <p>新增其他裝置或安全金鑰的 Passkey，遺失其中一把時仍可登入。帳號至少要保留一把。</p>

  <ul>
    {#each passkeys as passkey (passkey.id)}
      <li>
        <span>{describe(passkey)}{passkey.current ? "（目前登入使用）" : ""}</span>
        {#if confirming === passkey.id}
          <p>
            移除後無法再用這把 Passkey 登入{passkey.current ? "，你也會立即登出" : ""}。
          </p>
          <button class="danger" type="button" disabled={busy} onclick={() => remove(passkey)}>確認移除</button>
          <button type="button" disabled={busy} onclick={() => (confirming = null)}>取消</button>
        {:else}
          <button
            type="button"
            disabled={busy || passkeys.length < 2}
            aria-label={`移除${describe(passkey)}的 Passkey`}
            onclick={() => (confirming = passkey.id)}
          >移除</button>
        {/if}
      </li>
    {/each}
  </ul>

  <button type="button" disabled={busy} onclick={add}>新增 Passkey</button>

  {#if feedback}
    <p class:alert={feedback.role === "alert"} role={feedback.role}>{feedback.text}</p>
  {/if}
</section>

<style>
  section {
    display: grid;
    gap: 0.875rem;
    width: min(36rem, calc(100% - 2rem));
    margin: 1rem;
    padding: clamp(1rem, 4vw, 1.5rem);
    border: 1px solid var(--border);
    border-radius: 0.75rem;
    background: var(--surface);
  }

  h2,
  p,
  ul {
    margin: 0;
  }

  h2 {
    font-size: 1.25rem;
    font-weight: 650;
  }

  p {
    color: var(--fg-muted);
    line-height: 1.55;
  }

  ul {
    display: grid;
    padding: 0;
    list-style: none;
  }

  li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
    padding: 0.75rem 0;
    border-top: 1px solid var(--border);
    color: var(--fg);
  }

  li span {
    flex: 1 1 12rem;
  }

  li p {
    flex: 1 1 100%;
  }

  button {
    min-height: 2.75rem;
    padding: 0.625rem 0.75rem;
    border: 1px solid var(--border-strong);
    border-radius: 0.5rem;
    background: var(--surface);
    color: var(--fg);
    font: inherit;
    font-weight: 600;
    cursor: pointer;
  }

  button:not(:disabled):hover {
    background: var(--muted);
  }

  button:disabled {
    border-color: var(--border);
    background: var(--muted);
    color: var(--fg-muted);
    cursor: not-allowed;
  }

  .danger,
  .alert {
    color: var(--danger-fg);
  }
</style>
