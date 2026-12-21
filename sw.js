/*
 * VaultKeys service worker.
 *
 * Caches the app shell so the UI can open offline. It never caches or proxies
 * Google API calls (Drive, OAuth, GIS); those go straight to the network.
 * Vault data is never handled here — only ciphertext lives in localStorage.
 */

const CACHE_PREFIX = 'vaultkeys-shell-';
const LEGACY_CACHE_PREFIX = 'ciphernest-shell-';
const CACHE_NAME = `${CACHE_PREFIX}v1`;

const APP_SHELL = [
  './',
  './index.html',
  './manifest.webmanifest',
  './css/styles.css',
  './vendor/argon2.umd.min.js',
  './js/app.js',
  './js/crypto.js',
  './js/drive.js',
  './js/generator.js',
  './js/icons.js',
  './js/store.js',
  './js/vault.js',
  './js/words.js',
  './assets/icons/favicon.svg',
  './assets/icons/icon-192.png',
  './assets/icons/icon-512.png',
  './assets/icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      await cache.addAll(APP_SHELL.map((url) => new Request(url, { cache: 'reload' })));
      await self.skipWaiting();
    })(),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter(
            (key) =>
              key !== CACHE_NAME &&
              (key.startsWith(CACHE_PREFIX) || key.startsWith(LEGACY_CACHE_PREFIX)),
          )
          .map((key) => caches.delete(key)),
      );
      await self.clients.claim();
    })(),
  );
});

function isCacheableSameOrigin(request) {
  if (request.method !== 'GET') return false;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return false;
  // Never interfere with Google Drive/OAuth traffic, even if somehow proxied.
  if (url.hostname.endsWith('google.com') || url.hostname.endsWith('googleapis.com')) return false;
  return true;
}

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (!isCacheableSameOrigin(request)) return;

  const url = new URL(request.url);

  // Navigations: network first so a freshly deployed version is picked up,
  // falling back to the cached app shell when offline.
  if (request.mode === 'navigate') {
    event.respondWith(
      (async () => {
        try {
          const fresh = await fetch(request);
          if (fresh && fresh.ok) {
            const cache = await caches.open(CACHE_NAME);
            cache.put('./index.html', fresh.clone()).catch(() => {});
          }
          return fresh;
        } catch {
          const cache = await caches.open(CACHE_NAME);
          return (
            (await cache.match('./index.html')) ||
            (await cache.match('./')) ||
            new Response('VaultKeys is offline and its app shell is not cached yet.', {
              status: 503,
              headers: { 'Content-Type': 'text/plain; charset=utf-8' },
            })
          );
        }
      })(),
    );
    return;
  }

  // Code and assets: stale-while-revalidate. A copy is stored for offline use.
  // Note that after an update, a reload is needed to pick up changed modules.
  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(request, { ignoreSearch: url.pathname === '/' });
      const network = fetch(request)
        .then((response) => {
          if (response && response.ok && response.type === 'basic') {
            cache.put(request, response.clone()).catch(() => {});
          }
          return response;
        })
        .catch(() => null);
      if (cached) return cached;
      const fresh = await network;
      if (fresh) return fresh;
      return new Response('Offline', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    })(),
  );
});

self.addEventListener('message', (event) => {
  if (event.data === 'SKIP_WAITING') self.skipWaiting();
});
