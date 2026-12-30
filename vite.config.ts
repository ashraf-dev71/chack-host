import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import {defineConfig} from 'vite';
import {readFileSync} from 'fs';
import {createHash} from 'crypto';

// Single source of truth for the app version: package.json.
const pkg = JSON.parse(readFileSync(path.resolve(__dirname, 'package.json'), 'utf8'));

// Exact inline handler that promotes the async font preload to a
// stylesheet in index.html. The production CSP (script-src 'self' + the
// theme-script hash) would otherwise refuse inline event handlers, so the
// build allow-lists this one handler by hash ('unsafe-hashes'). Keep this
// string byte-identical to the onload attribute in index.html.
const FONT_ONLOAD_HANDLER = "this.onload=null;this.rel='stylesheet'";
const FONT_ONLOAD_HASH = createHash('sha256').update(FONT_ONLOAD_HANDLER).digest('base64');

export default defineConfig(() => {
  return {
    plugins: [
      react(),
      tailwindcss(),
      {
        // The CSP meta in index.html is for the deployed site; in dev it
        // would block Vite HMR / react-refresh inline preamble. Strip it
        // for `vite dev` only — production builds keep it untouched.
        name: 'strip-csp-in-dev',
        apply: 'serve',
        transformIndexHtml(html: string) {
          return html.replace(/<meta http-equiv="Content-Security-Policy"[^>]*>\s*/, '');
        },
      },
      {
        // Production only: allow-list the exact async-font onload handler
        // in the CSP by hash, so fonts load non-render-blocking without
        // 'unsafe-inline'. Fail the build loudly if either side drifts —
        // a silent mismatch would leave fonts unapplied in production.
        name: 'csp-font-onload-hash',
        apply: 'build',
        transformIndexHtml(html: string) {
          if (!html.includes(`onload="${FONT_ONLOAD_HANDLER}"`)) {
            throw new Error('async font onload handler not found in index.html');
          }
          const patched = html.replace(
            "script-src 'self'",
            `script-src 'self' 'unsafe-hashes' 'sha256-${FONT_ONLOAD_HASH}'`,
          );
          if (patched === html) {
            throw new Error('CSP script-src not found in index.html');
          }
          return patched;
        },
      },
    ],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    base: './',
    define: {
      __APP_VERSION__: JSON.stringify(pkg.version),
    },
    build: {
      outDir: 'dist',
      sourcemap: false,
      rollupOptions: {
        output: {
          // Function form: the object form only captured 'react' itself —
          // react-dom + scheduler stayed in the main chunk. Match by path
          // so the whole React runtime lands in a cacheable vendor chunk.
          manualChunks(id: string) {
            const modulePath = id.replace(/\\/g, '/');
            if (/\/node_modules\/(react|react-dom|scheduler)\//.test(modulePath)) return 'vendor';
            if (modulePath.includes('/node_modules/leaflet/')) return 'leaflet';
            return undefined;
          },
        },
      },
    },
    server: {
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modifyâfile watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
