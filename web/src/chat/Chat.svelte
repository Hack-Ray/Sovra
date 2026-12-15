<script lang="ts">
  import { SvelteMap } from "svelte/reactivity";
  import type { ChatMessage, ChatModel, ChatSnapshot, Conversation } from "./model";
  import VirtualMessages from "./VirtualMessages.svelte";
  import "./chat.css";

  interface Props {
    model: ChatModel;
    mode: "list" | "detail";
    openDetail: () => void;
    openList: () => void;
  }

  const { model, mode, openDetail, openList }: Props = $props();
  const statusLabel = { pending: "送出中", delivered: "已送達", failed: "傳送失敗" };
  let snapshot = $state.raw<ChatSnapshot>({ conversations: [], messages: [] });
  let selected = $state("direct");
  let threadId = $state<string>();
  let replyTo = $state<string>();
  let search = $state("");
  let filter = $state<"all" | "direct" | "channel">("all");
  let draft = $state("");
  let threadDraft = $state("");

  const conversation = $derived(snapshot.conversations.find((item) => item.id === selected) ?? snapshot.conversations[0]);
  const conversations = $derived(snapshot.conversations.filter((item) =>
    (filter === "all" || item.kind === filter) &&
    (item.title.includes(search.trim()) || item.subtitle.includes(search.trim())),
  ));
  const timeline = $derived(snapshot.messages.filter((item) => item.conversationId === conversation?.id && !item.threadId));
  const replies = $derived(snapshot.messages.filter((item) => item.conversationId === conversation?.id && item.threadId === threadId && threadId !== undefined));
  const thread = $derived(timeline.find((item) => item.id === threadId));
  const quote = $derived(snapshot.messages.find((item) => item.id === replyTo));
  const messagesById = $derived(new SvelteMap(snapshot.messages.map((item) => [item.id, item])));
  const threadCounts = $derived.by(() => {
    const counts = new SvelteMap<string, number>();
    for (const message of snapshot.messages) {
      if (message.threadId && !message.recalled) counts.set(message.threadId, (counts.get(message.threadId) ?? 0) + 1);
    }
    return counts;
  });

  $effect(() => model.subscribe((state) => { snapshot = state; }));

  function select(item: Conversation) {
    if (item.id !== selected) {
      selected = item.id;
      draft = "";
      replyTo = undefined;
      closeThread();
    }
    openDetail();
  }

  function closeThread() {
    threadId = undefined;
    threadDraft = "";
  }

  function openThread(id: string) {
    if (threadId !== id) threadDraft = "";
    threadId = id;
  }

  function send(event: SubmitEvent) {
    event.preventDefault();
    if (!conversation || !draft.trim()) return;
    if (replyTo && (!quote || quote.recalled)) {
      replyTo = undefined;
      return;
    }
    void model.send(conversation.id, draft, replyTo);
    draft = "";
    replyTo = undefined;
  }

  function sendThreadReply(event: SubmitEvent) {
    event.preventDefault();
    if (!conversation || !thread || thread.recalled || !threadDraft.trim()) return;
    void model.send(conversation.id, threadDraft, undefined, thread.id);
    threadDraft = "";
  }
</script>

{#snippet avatar(value: string, channel: boolean)}
  <span class="chat-avatar" class:chat-avatar-channel={channel} aria-hidden="true">{value}</span>
{/snippet}

{#snippet messageRow(message: ChatMessage)}
  {@const quoted = message.replyTo ? messagesById.get(message.replyTo) : undefined}
  <article class="chat-message" class:chat-own={message.own}
    class:chat-topic={conversation?.kind === "channel" && !message.threadId}
    class:chat-topic-active={message.id === thread?.id}
    data-testid="chat-message" data-message-id={message.id}>
    {#if !message.own && (conversation?.kind !== "channel" || message.threadId)}
      {@render avatar(message.author.slice(0, 1), conversation?.kind === "channel")}
    {/if}
    <div class="chat-message-content">
      <div class="chat-message-meta">
        <strong>{message.author}</strong>
        <span>{message.time}</span>
        {#if message.own && !message.recalled}
          <span class:chat-failed={message.status === "failed"} aria-live="polite">{statusLabel[message.status]}</span>
        {/if}
      </div>
      <div class="chat-bubble" class:chat-recalled={message.recalled}>
        {#if quoted && !message.recalled}
          <blockquote>{quoted.author} · {quoted.recalled ? "訊息已收回" : quoted.text}</blockquote>
        {/if}
        <p>{message.recalled ? "訊息已收回" : message.text}</p>
      </div>
      {#if !message.recalled}
        <div class="chat-message-actions">
          {#if message.status === "failed" && message.own}
            <button class="chat-retry" type="button" onclick={() => model.retry(message.id)}>重送</button>
          {/if}
          {#if !message.threadId && message.status === "delivered"}
            <button type="button" onclick={() => { replyTo = message.id; }}>回覆</button>
            {#if conversation?.kind === "channel"}
              <button type="button" data-testid="thread-toggle" onclick={() => openThread(message.id)}>
                {threadCounts.has(message.id) ? `${threadCounts.get(message.id)} 則回覆` : "開啟討論串"}
              </button>
            {/if}
          {/if}
          {#if message.own && message.status === "delivered"}
            <button type="button" onclick={() => model.recall(message.id)}>收回</button>
          {/if}
        </div>
      {/if}
    </div>
  </article>
{/snippet}

<div class="chat-workspace" class:chat-detail-mode={mode === "detail"} class:chat-thread-active={thread}>
  <aside class="chat-sidebar" aria-label="聊天瀏覽">
    <div class="chat-list-header">
      <div class="chat-list-heading">
        <strong>聊天</strong>
        <span class="chat-preview">本機預覽</span>
      </div>
      <label class="chat-search">
        <span class="chat-sr-only">搜尋對話</span>
        <input type="search" placeholder="搜尋本機對話" bind:value={search} />
      </label>
      <div class="chat-filters" aria-label="對話篩選">
        <button type="button" aria-pressed={filter === "all"} onclick={() => { filter = "all"; }}>全部</button>
        <button type="button" aria-pressed={filter === "direct"} onclick={() => { filter = "direct"; }}>私訊</button>
        <button type="button" aria-pressed={filter === "channel"} onclick={() => { filter = "channel"; }}>群組</button>
      </div>
    </div>
    <div class="chat-conversations" aria-label="對話列表">
      {#each conversations as item (item.id)}
        <button
          type="button"
          class="chat-conversation"
          aria-label={item.title}
          aria-current={mode === "detail" && conversation?.id === item.id ? "true" : undefined}
          onclick={() => select(item)}
        >
          {@render avatar(item.avatar, item.kind === "channel")}
          <span class="chat-conversation-info">
            <strong>{item.kind === "channel" ? `# ${item.title}` : item.title}</strong>
            <span>{item.subtitle}</span>
          </span>
          {#if item.unread > 0}
            <span class="chat-unread" aria-label={`${item.unread} 則未讀`}>{item.unread}</span>
          {/if}
        </button>
      {:else}
        <p class="chat-no-results">沒有符合的對話</p>
      {/each}
    </div>
  </aside>

  {#if mode === "list"}
    <section class="chat-empty" aria-label="聊天預覽">
      <div class="chat-empty-content">
        <div class="chat-empty-icon" aria-hidden="true">☰</div>
        <h2>選一個聊天開始</h2>
        <p>開啟私訊或頻道，試用這台裝置上的聊天預覽。</p>
      </div>
    </section>
  {:else if conversation}
    <section class="chat-detail" aria-label="對話內容">
      <header class="chat-detail-header">
        <button class="chat-back" type="button" aria-label="返回對話列表" onclick={openList}>←</button>
        {@render avatar(conversation.avatar, conversation.kind === "channel")}
        <div>
          <h2>{conversation.kind === "channel" ? `# ${conversation.title}` : conversation.title}</h2>
          <p>{conversation.subtitle}</p>
        </div>
      </header>
      {#key conversation.id}
        <VirtualMessages items={timeline} label="訊息列表" row={messageRow} />
      {/key}
      <form class="chat-composer" onsubmit={send}>
        {#if quote}
          <div class="chat-quote">
            <span>{quote.recalled ? "原訊息已收回，請取消回覆後再送出" : `回覆 ${quote.author} · ${quote.text}`}</span>
            <button type="button" onclick={() => { replyTo = undefined; }}>取消回覆</button>
          </div>
        {/if}
        <div class="chat-composer-controls">
          <textarea aria-label="訊息" placeholder="輸入訊息" rows="1" bind:value={draft}></textarea>
          <button type="submit" disabled={!draft.trim() || Boolean(quote?.recalled)}>送出</button>
        </div>
      </form>
    </section>
    {#if thread}
      <aside class="chat-thread" aria-label="討論串">
        <header class="chat-thread-header">
          <h2>討論串</h2>
          <button type="button" onclick={closeThread}>關閉討論串</button>
        </header>
        <div class="chat-thread-root">
          <strong>{thread.author}</strong>
          <p>{thread.recalled ? "訊息已收回" : thread.text}</p>
        </div>
        {#key thread.id}
          <VirtualMessages items={replies} label="討論串訊息" row={messageRow} />
        {/key}
        <form class="chat-composer" onsubmit={sendThreadReply}>
          {#if thread.recalled}
            <p class="chat-failed" role="status">原訊息已收回，無法傳送回覆。</p>
          {/if}
          <div class="chat-composer-controls">
            <textarea aria-label="討論串回覆" placeholder="回覆討論串" rows="1" bind:value={threadDraft}></textarea>
            <button type="submit" disabled={!threadDraft.trim() || thread.recalled}>送出回覆</button>
          </div>
        </form>
      </aside>
    {/if}
  {/if}
</div>
