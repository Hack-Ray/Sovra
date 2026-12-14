<script lang="ts">
  import { onMount, tick, untrack } from "svelte";
  import { routeFromHash, routes } from "./routes";
  import { applyTheme, parseTheme, saveTheme, type ThemePreference } from "./theme";

  interface Props {
    initialTheme: ThemePreference;
    systemTheme: MediaQueryList;
  }

  const { initialTheme, systemTheme }: Props = $props();
  let theme = $state(untrack(() => initialTheme));
  let route = $state(routeFromHash(window.location.hash));
  let heading: HTMLHeadingElement;

  function updateTitle() {
    document.title = `${route.label} · Sovra`;
  }

  async function navigate() {
    route = routeFromHash(window.location.hash);
    updateTitle();
    await tick();
    heading.focus();
  }

  function changeTheme(event: Event & { currentTarget: HTMLSelectElement }) {
    theme = parseTheme(event.currentTarget.value);
    applyTheme(theme, systemTheme.matches);
    saveTheme(theme);
  }

  onMount(() => {
    updateTitle();
    function syncSystemTheme() {
      applyTheme(theme, systemTheme.matches);
    }

    syncSystemTheme();
    systemTheme.addEventListener("change", syncSystemTheme);
    window.addEventListener("hashchange", navigate);

    return () => {
      systemTheme.removeEventListener("change", syncSystemTheme);
      window.removeEventListener("hashchange", navigate);
    };
  });
</script>

<div class="shell">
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
  </main>
</div>
