const scope = self.registration.scope;
const shell = new URL("index.html", scope).href;
const staticUrls = new Set(self.SOVRA_STATIC_FILES.map((file) => new URL(file, scope).href));
const cachePrefix = `sovra-static:${scope}:`;
const cacheName = cachePrefix + self.SOVRA_STATIC_VERSION;

self.addEventListener("install", (event) => {
  const requests = [...staticUrls].map((url) => new Request(url, {
    cache: "reload",
    credentials: "omit",
    redirect: "error"
  }));
  event.waitUntil(caches.open(cacheName).then((cache) => cache.addAll(requests)));
});

// The browser activates a new worker once the previous worker has no clients.
self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names
      .filter((name) => name.startsWith(cachePrefix) && name !== cacheName)
      .map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET" || request.headers.has("authorization") || request.headers.has("range")) return;

  const url = new URL(request.url);
  url.hash = "";
  const isShell = url.href === scope || url.href === shell;
  if ((request.mode === "navigate") !== isShell) return;

  const cacheUrl = isShell ? shell : url.href;
  if (!staticUrls.has(cacheUrl)) return;

  event.respondWith((async () => {
    const cache = await caches.open(cacheName);
    return await cache.match(cacheUrl) ?? fetch(request);
  })());
});
