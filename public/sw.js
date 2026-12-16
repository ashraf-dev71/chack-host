/* CheckHost service worker — careful minimal strategy:
   - Navigations: network-first (never strand users on a stale build),
     falling back to the cached app shell when offline.
   - Same-origin static assets: stale-while-revalidate.
   - Cross-origin / API requests: network only, never cached. */
const CACHE = 'checkhost-v2.3.0-shell-r2';

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE);
      // Precache the shell plus the hashed JS/CSS it references, so the app
      // works offline after the very first visit. Each item is best-effort:
      // one failure must not kill the whole service worker.
      const urls = new Set(['./', './manifest.webmanifest', './icon.svg', './icon-maskable.svg']);
      try {
        const shell = await fetch('./');
        if (shell.ok) {
          const html = await shell.clone().text();
          await cache.put('./', shell);
          for (const match of html.matchAll(/(?:src|href)="(\.?\/?assets\/[^"]+)"/g)) {
            urls.add(match[1].startsWith('./') ? match[1] : `./${match[1].replace(/^\//, '')}`);
          }
        }
      } catch { /* offline install; runtime caching will fill in */ }
      await Promise.allSettled([...urls].map((u) => cache.add(u)));
    })(),
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))),
    ),
  );
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return; // APIs/data: network only

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok && !response.redirected) {
            const copy = response.clone();
            event.waitUntil(
              caches.open(CACHE).then((cache) => cache.put('./', copy)).catch(() => {}),
            );
          }
          return response;
        })
        .catch(async () => (await caches.match('./')) || Response.error()),
    );
    return;
  }

  event.respondWith(
    caches.match(request).then((cached) => {
      const network = fetch(request)
        .then((response) => {
          if (response.ok && !response.redirected) {
            const copy = response.clone();
            event.waitUntil(
              caches.open(CACHE).then((cache) => cache.put(request, copy)).catch(() => {}),
            );
          }
          return response;
        })
        .catch(() => cached);
      return cached || network;
    }),
  );
});
