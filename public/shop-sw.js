
const CACHE_NAME = "pga-customer-shop-v1";

const APP_FILES = [
  "/shop.html",
  "/shop.webmanifest",
  "/pga-icon-192.png",
  "/pga-icon-512.png"
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(APP_FILES))
  );
  self.skipWaiting();
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys
          .filter(key => key.startsWith("pga-customer-shop-") && key !== CACHE_NAME)
          .map(key => caches.delete(key))
      )
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);

  if (request.method !== "GET" || url.origin !== self.location.origin) {
    return;
  }

  // Always get live prices and order data from the server.
  if (url.pathname.startsWith("/api/")) {
    return;
  }

  // App pages and static files: network first, cached fallback.
  event.respondWith(
    fetch(request).then(response => {
      if (response.ok && request.mode === "navigate") {
        const copy = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put("/shop.html", copy));
      }
      return response;
    }).catch(async () => {
      const cached = await caches.match(request);
      if (cached) return cached;

      if (request.mode === "navigate") {
        return (await caches.match("/shop.html")) ||
          new Response("Hakuna internet. Tafadhali jaribu tena.", {
            headers: {"Content-Type":"text/plain; charset=utf-8"}
          });
      }

      return new Response("Offline", {status:503});
    })
  );
});
