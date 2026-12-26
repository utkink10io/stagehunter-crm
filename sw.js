// Copie mobile : la dernière version téléchargée reste consultable sans réseau.
const CACHE = 'stagehunter-v1';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  const key = url.pathname;                               // ignore ?t=… : une seule copie de data.bin
  e.respondWith(fetch(e.request).then((r) => {
    if (r.ok) { const c = r.clone(); caches.open(CACHE).then((cache) => cache.put(key, c)); }
    return r;
  }).catch(() => caches.open(CACHE).then((cache) => cache.match(key)).then((r) => r || Response.error())));
});
