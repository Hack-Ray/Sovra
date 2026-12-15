<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import type { ChatMessage } from "./model";

  interface Props {
    items: ChatMessage[];
    label: string;
    row: Snippet<[ChatMessage]>;
  }

  const { items, label, row }: Props = $props();
  const estimate = 116;
  const overscan = 380;
  let viewport: HTMLDivElement;
  let viewportHeight = $state(500);
  let scrollTop = $state(0);
  let distances = $state<Record<string, number>>({});
  let followsEnd = $state(true);

  const offsets = $derived.by(() => {
    const values = [0];
    for (const item of items) values.push(values[values.length - 1] + (distances[item.id] ?? estimate));
    return values;
  });
  const total = $derived(offsets[offsets.length - 1]);
  const start = $derived(indexAt(Math.max(0, scrollTop - overscan), offsets));
  const end = $derived(Math.min(items.length, indexAt(scrollTop + viewportHeight + overscan, offsets) + 1));
  const visible = $derived(items.slice(start, end));

  function indexAt(offset: number, values: number[]) {
    let low = 0;
    let high = values.length - 1;
    while (low < high) {
      const middle = Math.floor((low + high + 1) / 2);
      if (values[middle] <= offset) low = middle;
      else high = middle - 1;
    }
    return Math.min(low, Math.max(0, values.length - 2));
  }

  function measure(element: HTMLDivElement, messageId: string) {
    const observer = new ResizeObserver(() => {
      const height = Math.ceil(element.getBoundingClientRect().height);
      if (height > 0 && distances[messageId] !== height) distances[messageId] = height;
    });
    observer.observe(element);
    return { destroy: () => observer.disconnect() };
  }

  function onscroll() {
    scrollTop = viewport.scrollTop;
    followsEnd = viewport.scrollHeight - scrollTop - viewport.clientHeight < 72;
  }

  function onkeydown(event: KeyboardEvent) {
    if (event.key !== "Home" && event.key !== "End") return;
    if (event.target !== viewport && !(event.target instanceof HTMLButtonElement)) return;
    event.preventDefault();
    viewport.focus({ preventScroll: true });
    followsEnd = event.key === "End";
    viewport.scrollTop = followsEnd ? viewport.scrollHeight : 0;
    scrollTop = viewport.scrollTop;
  }

  onMount(() => {
    const observer = new ResizeObserver(() => {
      viewportHeight = viewport.clientHeight;
    });
    observer.observe(viewport);
    return () => observer.disconnect();
  });

  $effect(() => {
    if (followsEnd && total >= 0 && viewportHeight > 0 && viewport) {
      viewport.scrollTop = viewport.scrollHeight;
      scrollTop = viewport.scrollTop;
    }
  });
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions (This focusable scroll region implements Home and End for virtual rows.) -->
<div
  class="virtual-viewport"
  role="region"
  aria-label={label}
  tabindex="0"
  data-testid="message-scroll"
  bind:this={viewport}
  {onscroll}
  {onkeydown}
>
  {#if items.length === 0}
    <p class="virtual-empty">尚無訊息</p>
  {:else}
    <div role="list">
      <div aria-hidden="true" style:height={`${offsets[start]}px`}></div>
      {#each visible as item, index (item.id)}
        <div role="listitem" aria-posinset={start + index + 1} aria-setsize={items.length} use:measure={item.id}>
          {@render row(item)}
        </div>
      {/each}
      <div aria-hidden="true" style:height={`${total - (offsets[end] ?? total)}px`}></div>
    </div>
  {/if}
</div>

<style>
  .virtual-viewport {
    min-width: 0;
    min-height: 0;
    overflow: auto;
    overflow-anchor: none;
    overscroll-behavior: contain;
    scrollbar-gutter: stable;
  }

  .virtual-empty {
    margin: 1.5rem;
    color: var(--fg-muted);
    text-align: center;
  }
</style>
