/* CheckHost service worker — careful minimal strategy:
   - Navigations: network-first (never strand users on a stale build),
     falling back to the cached app shell when offline.
   - Same-origin static assets: stale-while-revalidate.
   - Cross-origin / API requests: network only, never cached.
   - Updates: the new worker activates immediately (skipWaiting + claim,
     matching the reload toast in src/main.tsx, which only reloads — it
     sends no SKIP_WAITING message, so a waiting worker would re-offer the
     toast on every load until all tabs closed). To keep that safe for a
     still-open old page, activate keeps the PREVIOUS version's cache:
     its lazy chunks (content-hashed names the new deploy no longer
     serves) stay reachable via caches.match, which searches all caches.
     Only older-than-previous CheckHost caches are pruned. */
// NOTE: this cache name is bumped by hand each release (a service worker
// cannot import package.json). Keep it in sync with package.json "version"
// or old caches are never purged. Current: v2.5.0.
const CACHE = 'checkhost-v2.6.0-shell';

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE);
      // Precache the shell plus the hashed JS/CSS it references (main +
      // vendor + main CSS), so the app works offline after the very first
      // visit. Lazy chunks (map/leaflet, DNS Lab, …) are NOT precached —
      // they are runtime-cached by the fetch handler on first use, so
      // install stays small and fast. Each item is best-effort: one
      // failure must not kill the whole service worker.
      const urls = new Set(['./', './manifest.webmanifest', './icon.svg', './icon-maskable.svg',
        './icon-192.png', './icon-512.png', './icon-maskable-512.png', './apple-touch-icon.png']);
      try {
        // no-cache: the shell must be the new deploy's, not an HTTP-cached
        // copy of the previous build (GitHub Pages serves max-age=600).
        const shell = await fetch('./', { cache: 'no-cache' });
        if (shell.ok) {
          const html = await shell.clone().text();
          await cache.put('./', shell);
          urls.delete('./'); // already cached above — do not fetch it again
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
    (async () => {
      // caches.keys() is in creation order: the last CheckHost cache that
      // is not the current one is the previous release's. Keep it (see the
      // update note at the top); prune only older CheckHost caches and
      // leave any foreign caches on this origin untouched.
      const keys = await caches.keys();
      const previous = keys.filter((k) => k.startsWith('checkhost-') && k !== CACHE).pop();
      await Promise.all(
        keys
          .filter((k) => k.startsWith('checkhost-') && k !== CACHE && k !== previous)
          .map((k) => caches.delete(k)),
      );
      await self.clients.claim();
    })(),
  );
});

// Fetch from the network and store a copy under cacheKey without delaying
// the response on the cache write. `done` settles only after both the
// fetch and the store finish, so handing it to waitUntil synchronously
// keeps the worker alive until the write lands. (Registering waitUntil
// later, from inside a .then(), can throw or lose the write once the
// respondWith promise has settled — e.g. the SWR cached-hit path.)
function fetchAndStore(request, cacheKey) {
  let stored = Promise.resolve();
  const network = fetch(request).then((response) => {
    if (response.ok && !response.redirected) {
      const copy = response.clone();
      stored = caches.open(CACHE)
        .then((cache) => cache.put(cacheKey, copy))
        .catch(() => {});
    }
    return response;
  });
  return { network, done: network.catch(() => {}).then(() => stored) };
}

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return; // APIs/data: network only

  if (request.mode === 'navigate') {
    const { network, done } = fetchAndStore(request, './');
    event.waitUntil(done);
    event.respondWith(
      network.catch(async () => (await caches.match('./')) || Response.error()),
    );
    return;
  }

  // Stale-while-revalidate: cached copy wins immediately when present,
  // the network refresh updates the cache for next time.
  const { network, done } = fetchAndStore(request, request);
  event.waitUntil(done);
  event.respondWith(
    caches.match(request).then((cached) => cached || network),
  );
});
