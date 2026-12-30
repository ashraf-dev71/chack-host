import {StrictMode} from 'react';
import {createRoot} from 'react-dom/client';
import App from './App.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import './index.css';
import { showToast } from './components/copyText.ts';

// A deploy can invalidate lazy chunk hashes held by an open tab; Vite
// fires vite:preloadError then. Reload once to pick up the new build
// instead of leaving a dead lazy card (guarded against reload loops).
window.addEventListener('vite:preloadError', (event) => {
  try {
    const KEY = 'checkhost_preload_reload_at';
    const last = Number(sessionStorage.getItem(KEY) || 0);
    if (Date.now() - last < 60_000) return;
    sessionStorage.setItem(KEY, String(Date.now()));
  } catch { /* storage unavailable: still reload once below */ }
  event.preventDefault();
  window.location.reload();
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary label="app">
      <App />
    </ErrorBoundary>
  </StrictMode>,
);

// PWA: register the service worker in production only. When a new version
// is installed and waiting, offer a one-tap reload toast instead of
// silently serving the old build until every tab closes.
if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register(`${import.meta.env.BASE_URL}sw.js`)
      .then((registration) => {
        const offerReload = () => {
          // Only when an old worker already controls the page is this an
          // update (first install needs no reload).
          if (!navigator.serviceWorker.controller) return;
          const bn = (localStorage.getItem('checkhost_lang') || '') === 'bn';
          showToast(
            bn ? 'নতুন সংস্করণ তৈরি — রিলোড করলেই পাবেন' : 'A new version is ready',
            {
              kind: 'info',
              duration: 0,
              actionLabel: bn ? 'রিলোড' : 'Reload',
              onAction: () => window.location.reload(),
            },
          );
        };
        if (registration.waiting) offerReload();
        registration.addEventListener('updatefound', () => {
          const worker = registration.installing;
          if (!worker) return;
          worker.addEventListener('statechange', () => {
            if (worker.state === 'installed') offerReload();
          });
        });
      })
      .catch(() => {
        // Offline support is best-effort; the app works without it.
      });
  });
}
