import { createServer } from 'vite'
import { unstable_startWorker } from 'wrangler'

const port = 5175
const origin = `http://localhost:${port}`
const worker = await unstable_startWorker({
  config: 'wrangler.jsonc',
  // Vite serves the SPA directly, so a production build isn't required.
  assets: 'web/public',
  bindings: {
    AUTH_BASE_URL: { type: 'plain_text', value: origin },
    FINGERPRINT_ALLOWED_ORIGINS: { type: 'plain_text', value: origin },
  },
  dev: {
    server: { hostname: '127.0.0.1', port: 0 },
    inspector: false,
    remote: false,
    inferOriginFromRoutes: false,
    persist: '.wrangler/live',
    watch: true,
  },
})

let vite
try {
  // vite.config.ts reads BACKEND_URL when it builds the proxy rules.
  process.env.BACKEND_URL = (await worker.url).origin
  vite = await createServer({
    root: import.meta.dirname,
    server: {
      host: '127.0.0.1',
      port,
      // Keep local Worker credentials and persisted data outside Vite's file server.
      fs: { allow: ['.', '../packages/ui', '../node_modules'] },
    },
  })
  worker.raw.on('reloadComplete', () => vite.ws.send('workpass:worker-reloaded', {}))
  worker.raw.on('error', (error) => console.error(error.cause ?? error))
  await vite.listen()
  console.log(`WorkPass live preview at ${origin}`)
  await new Promise((resolve) => {
    process.once('SIGINT', resolve)
    process.once('SIGTERM', resolve)
  })
} finally {
  await Promise.all([vite?.close(), worker.dispose()])
}
