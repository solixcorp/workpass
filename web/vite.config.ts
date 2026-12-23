import { createHash } from 'node:crypto'
import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import type { AcceptedPlugin } from 'postcss'
import { defineConfig } from 'vite'

// Paths served by the backend Worker. Keep in sync with assets.run_worker_first
// in ../wrangler.jsonc; anything else falls through to the SPA.
const BACKEND_PATHS = [
  '/api',
  '/.well-known',
  '/saml',
  '/wsfed',
  '/scim',
  '/sign-in',
  '/auth',
  '/oauth2',
  '/enduser',
  '/idp',
  '/health',
  '/dev',
  '/_internal',
  '/application',
  '/profile-picture',
  '/posture',
]

const BACKEND_TARGET = process.env.BACKEND_URL ?? 'http://localhost:8787'

/** Noon (noon-ui), the design system, lives in ../packages/ui as a git subtree; the app reads its source. */
const NOON = path.resolve(import.meta.dirname, '../packages/ui/src')

/**
 * Noon's component styles go in Tailwind's `components` layer, so a utility passed through
 * `className` (`w-full`, `mt-2`) still wins over the component's own rule, as it does for every
 * other component in the app. The order statement comes first in every Noon file: whichever
 * stylesheet the browser meets first, the layers stack the same way (theme, base, components, utilities).
 */
const noonLayer: AcceptedPlugin = {
  postcssPlugin: 'workpass:noon-layer',
  Once(root, { AtRule }) {
    const file = root.source?.input.file ?? ''
    if (!file.startsWith(NOON) || !file.endsWith('.module.css')) return
    const layer = new AtRule({ name: 'layer', params: 'components' })
    layer.append(root.nodes)
    root.removeAll()
    root.append(new AtRule({ name: 'layer', params: 'theme, base, components, utilities' }), layer)
  },
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: [
      { find: '@', replacement: path.resolve(import.meta.dirname, './src') },
      { find: /^noon-ui$/, replacement: path.join(NOON, 'index.ts') },
    ],
    // Noon is a workspace package with its own node_modules: one React for both.
    dedupe: ['react', 'react-dom'],
  },
  css: {
    postcss: { plugins: [noonLayer] },
    modules: {
      // Readable class names, as in Noon's own build: noon-Button-btn-1a2b3
      generateScopedName: (local, file) => {
        const name = path.basename(file).replace(/\.module\.css(\?.*)?$/, '')
        const hash = createHash('sha256').update(`${name}:${local}`).digest('hex').slice(0, 5)
        return `noon-${name}-${local}-${hash}`
      },
    },
  },
  build: {
    // Noon's colours are light-dark() pairs and its components use color-mix() and :has().
    // Older CSS targets would make the minifier rewrite light-dark() into variables that the
    // theme switch (data-theme on <html>) does not set. Same browsers as Noon's own build.
    cssTarget: ['chrome123', 'edge123', 'firefox120', 'safari17.5'],
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      ...Object.fromEntries(
        // A bare prefix would also match longer paths (`/dev` would catch `/device`), so match whole segments.
        BACKEND_PATHS.map((prefix) => [`^${prefix.replaceAll('.', '\\.')}(?:[/?]|$)`, { target: BACKEND_TARGET }]),
      ),
      // Test accounts and the codes sent to them, for the debug panel (src/features/auth/debug/accounts.ts).
      ...(process.env.DEBUG_HELPER_URL ? { '^/__debug/': { target: process.env.DEBUG_HELPER_URL } } : {}),
    },
  },
})
