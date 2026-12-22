/* CheckHost service worker — careful minimal strategy:
   - Navigations: network-first (never strand users on a stale build),
     falling back to the cached app shell when offline.
   - Same-origin static assets: stale-while-revalidate.
   - Cross-origin / API requests: network only, never cached. */
// NOTE: this cache name is bumped by hand each release (a service worker
// cannot import package.json). Keep it in sync with package.json "version"
// or old caches are never purged. Current: v2.4.2.
const CACHE = 'checkhost-v2.4.2-shell';

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE);
      // Precache the shell plus the hashed JS/CSS it references, so the app
      // works offline after the very first visit. Each item is best-effort:
      // one failure must not kill the whole service worker.
      const urls = new Set(['./', './manifest.webmanifest', './icon.svg', './icon-maskable.svg',
        './icon-192.png', './icon-512.png', './icon-maskable-512.png', './apple-touch-icon.png']);
      try {
        const shell = await fetch('./');
        if (shell.ok) {
          const html = await shell.clone().text();
          await cache.put('./', shell);
          for (const match of html.matchAll(/(?:src|href)="(\.?\/?assets\/[^"]+)"/g)) {
            urls.add(match[1].startsWith('./') ? match[1] : `./${match[1].replace(/^\//, '')}`);
          }
          // Lazy chunks (InteractiveMap + leaflet) are not referenced from
          // index.html — only from inside the main JS bundle (Vite
          // __vite__mapDeps / dynamic import). Scan the shell JS for hashed
          // asset names so the map also works offline after the FIRST visit,
          // before it was ever opened online. Names are content-hashed, so
          // this survives rebuilds without a precache manifest.
          const jsUrls = [...urls].filter((u) => u.endsWith('.js'));
          await Promise.allSettled(jsUrls.map(async (u) => {
            const res = await fetch(u);
            if (!res.ok) return;
            const code = await res.text();
            for (const m of code.matchAll(/assets\/[A-Za-z0-9._-]+\.(?:js|css)/g)) {
              urls.add(`./${m[0]}`);
            }
            // Vite references lazy chunks relative to the bundle itself:
            // "./InteractiveMap-<hash>.js" (in __vite__mapDeps / import()).
            for (const m of code.matchAll(/"\.\/([A-Za-z0-9._-]+\.(?:js|css))"/g)) {
              if (m[1] !== 'sw.js') urls.add(`./assets/${m[1]}`); // skip SW registration string
            }
          }));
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
