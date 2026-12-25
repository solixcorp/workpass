// WorkPass on an approval device: shows the notification the server sends about a request waiting for an answer,
// and opens the page where it is answered. Nothing is cached and no request passes through here. The message never
// holds the number to tap, and the notification has no button that approves: that happens on the page, with the
// device's key.

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()))

const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : '')
const inApp = (value) => (typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') && !value.includes('\\') ? value : '/a')

self.addEventListener('push', (event) => {
  let data = {}
  try {
    data = event.data ? event.data.json() : {}
  } catch {
    // Shown all the same: a push without a notification can cost the browser its subscription.
  }
  // Held back by the push service past its time: say so instead of asking.
  const over = typeof data.expiresAt === 'number' && data.expiresAt < Date.now()
  event.waitUntil(
    self.registration.showNotification(text(data.title, 120) || 'WorkPass', {
      body: over ? '이 요청은 시간이 지났어요.' : text(data.body, 300),
      tag: text(data.tag, 64) || 'workpass',
      renotify: !over,
      icon: '/icon-192.png',
      lang: 'ko',
      timestamp: Date.now(),
      data: { url: inApp(data.url) },
    }),
  )
})

self.addEventListener('notificationclick', (event) => {
  event.notification.close()
  const target = new URL(inApp(event.notification.data && event.notification.data.url), self.location.origin)
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true })
      // The page already open comes forward; any other tab is left as it is, a form in it included.
      const open = windows.find((client) => {
        const url = new URL(client.url)
        return url.origin === target.origin && url.pathname === target.pathname && url.search === target.search
      })
      if (open) return open.focus()
      return self.clients.openWindow(target.href)
    })(),
  )
})
