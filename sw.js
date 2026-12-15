// Offline support: network first, fall back to cache. Only the app's own files and the Firebase SDK are cached.
const CACHE = 'tyb-v105';
const FILES = ['./', './index.html', './manifest.json', './apple-touch-icon.png', './icon-192.png', './icon-512.png','./jsqr.min.js','./privacy.html','./icon-maskable-192.png','./icon-maskable-512.png','./qrcode.js','./favicon-32.png','./favicon.ico'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES)));
  self.skipWaiting();
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  const sdk = url.hostname === 'www.gstatic.com' && url.pathname.startsWith('/firebasejs/');
  if (url.origin !== self.location.origin && !sdk) return; // never touch Firebase/Google API traffic
  e.respondWith(
    (e.request.mode === 'navigate' ? fetch(e.request.url, { cache: 'no-cache', credentials: 'same-origin' }).then(r => r.redirected ? r.blob().then(b => new Response(b, { status: r.status, headers: r.headers })) : r) : fetch(e.request)) // pages skip the stale browser cache so updates show at once
      .then(res => { if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); } return res; })
      .catch(() => caches.match(e.request, { ignoreSearch: true }))
  );
});

// Push notifications (Firebase Cloud Messaging web push) and taps on notifications.
self.addEventListener('push', e => {
  let j = {};
  try { j = e.data ? e.data.json() : {}; } catch (x) { j = { notification: { title: 'Track your Bucks', body: e.data ? e.data.text() : '' } }; }
  const n = j.notification || {}, d = j.data || {};
  const title = n.title || d.title || 'Track your Bucks', body = n.body || d.body || '';
  const url = d.url || (j.fcmOptions && j.fcmOptions.link) || './?inbox=1';
  e.waitUntil(self.registration.showNotification(title, { body, icon: 'icon-192.png', badge: 'icon-192.png', tag: d.tag || undefined, data: { url } }));
});
self.addEventListener('notificationclick', e => {
  const d = e.notification.data || {};
  e.notification.close();
  let u = d.url || './?inbox=1';
  if (d.quick && (e.action === 'voice' || e.action === 'receipt')) u = './?add=1&mode=' + e.action;
  const url = new URL(u, self.registration.scope).href;
  /* Quick add stays pinned: show it again after it was tapped */
  if (d.quick) e.waitUntil(self.registration.showNotification(e.notification.title || 'Add an expense', { tag: 'tyb-quick', body: e.notification.body, icon: 'icon-192.png', badge: 'icon-192.png', silent: true, requireInteraction: true, data: d, actions: [{ action: 'voice', title: '🎤 Voice' }, { action: 'receipt', title: '🧾 Receipt' }] }));
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(cs => {
    for (const c of cs) { if (c.url.startsWith(self.registration.scope) && 'focus' in c) { c.navigate(url).catch(() => {}); return c.focus(); } }
    return self.clients.openWindow(url);
  }));
});
