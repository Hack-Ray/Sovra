<script lang="ts">
  interface Props {
    ready: boolean;
    busy: boolean;
    hasHandle: boolean;
    signedIn: boolean;
    feedback: { role: "alert" | "status"; text: string } | null;
    register: () => Promise<void>;
    signIn: () => Promise<void>;
  }

  const { ready, busy, hasHandle, signedIn, feedback, register, signIn }: Props = $props();
</script>

<section aria-labelledby="passkey-title" aria-busy={busy}>
  <h2 id="passkey-title">用通行金鑰（passkey）登入</h2>
  <p>使用指紋、臉部辨識、安全金鑰或裝置解鎖來驗證身分。</p>

  {#if signedIn}
    <a href="#/chats">返回對話列表</a>
  {:else}
    <button class:primary={hasHandle} type="button" disabled={!ready || !hasHandle} onclick={signIn}>
      使用 Passkey 登入
    </button>
    <button class:primary={!hasHandle} type="button" disabled={!ready || hasHandle} onclick={register}>
      使用 Passkey 註冊
    </button>
  {/if}

  {#if feedback}
    <p class:alert={feedback.role === "alert"} role={feedback.role}>{feedback.text}</p>
  {/if}
</section>

<style>
  section {
    display: grid;
    gap: 0.875rem;
    width: min(30rem, calc(100% - 2rem));
    margin: clamp(1rem, 5vw, 3rem) auto;
    padding: clamp(1rem, 4vw, 1.5rem);
    border: 1px solid var(--border);
    border-radius: 0.75rem;
    background: var(--surface);
  }

  h2,
  p {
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

  button,
  a {
    display: grid;
    place-items: center;
    min-height: 2.75rem;
    padding: 0.625rem 0.75rem;
    border: 1px solid var(--border-strong);
    border-radius: 0.5rem;
    background: var(--surface);
    color: var(--fg);
    font: inherit;
    font-weight: 600;
    text-decoration: none;
    cursor: pointer;
  }

  .primary {
    border-color: var(--primary);
    background: var(--primary);
    color: var(--on-primary);
  }

  button:not(:disabled):hover,
  a:hover {
    background: var(--muted);
  }

  button.primary:not(:disabled):hover {
    border-color: var(--primary-strong);
    background: var(--primary-strong);
  }

  button:disabled {
    border-color: var(--border);
    background: var(--muted);
    color: var(--fg-muted);
    cursor: not-allowed;
  }

  .alert {
    color: var(--danger-fg);
  }
</style>
