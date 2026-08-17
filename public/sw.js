/**
 * SECURITI Service Worker
 * 
 * Implements caching strategies for PWA functionality:
 * - Cache-first for static assets (icons, fonts, styles)
 * - Network-first for API calls (real-time data)
 * - Stale-while-revalidate for navigation and HTML
 * - Offline fallback page when network unavailable
 */

const CACHE_NAME = 'securiti-v2.4.1';
const STATIC_CACHE = 'securiti-static-v1';
const API_CACHE = 'securiti-api-v1';
const DYNAMIC_CACHE = 'securiti-dynamic-v1';

// Static assets to pre-cache during install
const PRECACHE_URLS = [
  '/',
  '/manifest.json',
  // Add other static resources as needed
];

// API endpoints that should use network-first strategy
const API_PATTERNS = [
  /\/api\//,
  /\/api-docs/,
];

// Static file patterns for cache-first strategy
const STATIC_PATTERNS = [
  /\.js$/,
  /\.css$/,
  /\.woff2?$/,
  /\.ttf$/,
  /\.otf$/,
  /\.eot$/,
  /\/icons\//,
  /\/images\//,
  /\/_next\/static\//,
];

// ============================================================================
// INSTALL EVENT - Precache static assets
// ============================================================================
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(STATIC_CACHE)
      .then((cache) => {
        console.log('[SW] Precaching static assets');
        return cache.addAll(PRECACHE_URLS);
      })
      .then(() => {
        // Skip waiting to activate immediately
        return self.skipWaiting();
      })
      .catch((error) => {
        console.error('[SW] Precache failed:', error);
      })
  );
});

// ============================================================================
// ACTIVATE EVENT - Clean up old caches
// ============================================================================
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((cacheNames) => {
        return Promise.all(
          cacheNames
            .filter((name) => {
              // Delete old versions of our caches
              return name.startsWith('securiti-') && 
                     name !== STATIC_CACHE && 
                     name !== API_CACHE && 
                     name !== DYNAMIC_CACHE;
            })
            .map((name) => {
              console.log('[SW] Deleting old cache:', name);
              return caches.delete(name);
            })
        );
      })
      .then(() => {
        // Take control of all clients immediately
        return self.clients.claim();
      })
  );
});

// ============================================================================
// FETCH EVENT - Route requests based on type
// ============================================================================
self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);

  // Only handle GET requests
  if (request.method !== 'GET') {
    return;
  }

  // Skip non-http(s) requests
  if (!url.protocol.startsWith('http')) {
    return;
  }

  // Route based on request type
  if (isAPIRequest(url)) {
    // Network-first for API calls
    event.respondWith(networkFirst(request, API_CACHE));
  } else if (isStaticRequest(url)) {
    // Cache-first for static assets
    event.respondWith(cacheFirst(request, STATIC_CACHE));
  } else if (request.mode === 'navigate') {
    // Stale-while-revalidate for navigation
    event.respondWith(staleWhileRevalidate(request, DYNAMIC_CACHE));
  } else {
    // Default: network-first with cache fallback
    event.respondWith(networkFirst(request, DYNAMIC_CACHE));
  }
});

// ============================================================================
// CACHING STRATEGIES
// ============================================================================

/**
 * Cache-first strategy
 * Returns cached response if available, otherwise fetches from network
 */
async function cacheFirst(request, cacheName) {
  const cache = await caches.open(cacheName);
  const cachedResponse = await cache.match(request);

  if (cachedResponse) {
    // Update cache in background
    fetchAndCache(request, cacheName);
    return cachedResponse;
  }

  try {
    const networkResponse = await fetch(request);
    
    if (networkResponse.ok) {
      cache.put(request, networkResponse.clone());
    }
    
    return networkResponse;
  } catch (error) {
    // Return offline fallback for navigation requests
    if (request.mode === 'navigate') {
      return getOfflineFallback();
    }
    throw error;
  }
}

/**
 * Network-first strategy
 * Tries network first, falls back to cache
 */
async function networkFirst(request, cacheName) {
  const cache = await caches.open(cacheName);

  try {
    const networkResponse = await fetch(request);

    if (networkResponse.ok) {
      // Cache successful responses
      cache.put(request, networkResponse.clone());
      
      // For API responses, cache for shorter time
      if (isAPIRequest(new URL(request.url))) {
        // Could implement TTL-based invalidation here
      }
    }

    return networkResponse;
  } catch (error) {
    // Try to return cached version
    const cachedResponse = await cache.match(request);

    if (cachedResponse) {
      return cachedResponse;
    }

    // Return offline fallback for navigation requests
    if (request.mode === 'navigate') {
      return getOfflineFallback();
    }

    throw error;
  }
}

/**
 * Stale-while-revalidate strategy
 * Returns cached response immediately while updating cache in background
 */
async function staleWhileRevalidate(request, cacheName) {
  const cache = await caches.open(cacheName);
  const cachedResponse = await cache.match(request);

  // Fetch in background to update cache
  const fetchPromise = fetchAndCache(request, cacheName);

  // Return cached response or wait for network
  if (cachedResponse) {
    return cachedResponse;
  }

  try {
    return await fetchPromise;
  } catch (error) {
    if (request.mode === 'navigate') {
      return getOfflineFallback();
    }
    throw error;
  }
}

/**
 * Fetch and cache helper
 */
async function fetchAndCache(request, cacheName) {
  try {
    const networkResponse = await fetch(request);

    if (networkResponse.ok) {
      const cache = await caches.open(cacheName);
      cache.put(request, networkResponse.clone());
    }

    return networkResponse;
  } catch (error) {
    return null;
  }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function isAPIRequest(url) {
  return API_PATTERNS.some(pattern => pattern.test(url.pathname));
}

function isStaticRequest(url) {
  return STATIC_PATTERNS.some(pattern => pattern.test(url.pathname));
}

async function getOfflineFallback() {
  const cache = await caches.open(STATIC_CACHE);
  const fallback = await cache.match('/offline.html');

  if (fallback) {
    return fallback;
  }

  // Return a basic offline response
  return new Response(
    `<!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>SECURITI - Offline</title>
      <style>
        body {
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
          background: #0a0a0f;
          color: #fff;
          display: flex;
          align-items: center;
          justify-content: center;
          min-height: 100vh;
          margin: 0;
          padding: 20px;
          text-align: center;
        }
        .container { max-width: 400px; }
        .icon { 
          width: 80px; 
          height: 80px; 
          margin: 0 auto 24px;
          background: linear-gradient(135deg, #6366f1, #a855f7);
          border-radius: 20px;
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 40px;
        }
        h1 { font-size: 24px; margin-bottom: 12px; }
        p { color: #888; line-height: 1.6; margin-bottom: 24px; }
        button {
          background: #6366f1;
          color: white;
          border: none;
          padding: 14px 28px;
          border-radius: 12px;
          font-size: 16px;
          cursor: pointer;
          font-weight: 600;
        }
      </style>
    </head>
    <body>
      <div class="container">
        <div class="icon">🛡️</div>
        <h1>You're Offline</h1>
        <p>It looks like you've lost your internet connection. Please check your network settings and try again.</p>
        <button onclick="window.location.reload()">Try Again</button>
      </div>
    </body>
    </html>`,
    {
      status: 503,
      statusText: 'Service Unavailable',
      headers: new Headers({ 'Content-Type': 'text/html' })
    }
  );
}

// ============================================================================
// BACKGROUND SYNC FOR OFFLINE ACTIONS
// ============================================================================

self.addEventListener('sync', (event) => {
  if (event.tag === 'sync-scans') {
    event.waitUntil(syncPendingScans());
  } else if (event.tag === 'sync-findings') {
    event.waitUntil(syncPendingFindings());
  }
});

async function syncPendingScans() {
  // Sync pending scan results when back online
  console.log('[SW] Syncing pending scans...');
}

async function syncPendingFindings() {
  // Sync pending finding updates when back online
  console.log('[SW] Syncing pending findings...');
}

// ============================================================================
// PUSH NOTIFICATIONS
// ============================================================================

self.addEventListener('push', (event) => {
  let data = {
    title: 'SECURITI',
    body: 'New notification',
    icon: '/icons/icon-192x192.png',
    badge: '/icons/icon-72x72.png',
    data: {}
  };

  if (event.data) {
    data = { ...data, ...event.data.json() };
  }

  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      icon: data.icon,
      badge: data.badge,
      data: data.data,
      actions: [
        { action: 'view', title: 'View' },
        { action: 'dismiss', title: 'Dismiss' }
      ]
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();

  if (event.action === 'view' || !event.action) {
    event.waitUntil(
      self.clients.matchAll({ type: 'window', includeUncontrolled: true })
        .then((clientList) => {
          // Focus existing window or open new one
          for (const client of clientList) {
            if (client.url.includes(self.location.origin) && 'focus' in client) {
              return client.focus();
            }
          }
          return self.clients.openWindow('/');
        })
    );
  }
});

// ============================================================================
// MESSAGE HANDLING FROM MAIN THREAD
// ============================================================================

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }

  if (event.data && event.data.type === 'CLEAR_CACHE') {
    event.waitUntil(
      caches.keys().then((names) =>
        Promise.all(names.map((name) => caches.delete(name)))
      )
    );
  }
});

console.log('[SW] SECURITI Service Worker loaded');
