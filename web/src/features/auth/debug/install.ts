import { debugLink } from './link'
import { replaceMethod } from './replace'
import { DebugServer, SPEEDS } from './server'

/** Puts the debug server between the page and everything it asks: requests, the passkey dialog, the location. */

const ONCE = Symbol.for('workpass:debug-installed')

const wait = (ms: number, signal?: AbortSignal | null) =>
  new Promise<void>((resolve, reject) => {
    const stop = () => reject(new DOMException('Aborted', 'AbortError'))
    if (signal?.aborted) return stop()
    signal?.addEventListener('abort', stop, { once: true })
    // Infinity: no answer at all.
    if (Number.isFinite(ms)) setTimeout(resolve, ms)
  })

function bodyOf(init?: RequestInit): Record<string, unknown> {
  try {
    const body: unknown = JSON.parse(String(init?.body))
    return body && typeof body === 'object' ? (body as Record<string, unknown>) : {}
  } catch {
    return {}
  }
}

const bytes = (text: string) => new TextEncoder().encode(text).buffer

/** As much of a passkey's answer as the page passes on. */
const credential = () => ({
  id: 'debug',
  rawId: bytes('debug'),
  type: 'public-key',
  authenticatorAttachment: 'platform',
  response: { authenticatorData: bytes('debug'), clientDataJSON: bytes('{}'), signature: bytes('debug'), userHandle: null },
  getClientExtensionResults: () => ({}),
  toJSON: () => ({}),
})

export function installDebugServer(): DebugServer {
  const kept = window as unknown as Record<symbol, DebugServer | undefined>
  // A hot reload runs this again; the page is already behind the first one.
  if (kept[ONCE]) return (debugLink.server = kept[ONCE])
  const server = new DebugServer(
    () => debugLink.listeners.forEach((listener) => listener()),
    () => debugLink.page?.request ?? '',
  )
  kept[ONCE] = debugLink.server = server

  debugLink.fetch = async (realFetch, input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input), window.location.origin)
    if (url.origin !== window.location.origin) return realFetch(input, init)
    const path = url.pathname
    const op = server.opOf(path)
    const mine = path.startsWith('/__debug/password') || op !== undefined || path === '/api/auth/oauth2/continue'
    const signal = init?.signal ?? (input instanceof Request ? input.signal : null)
    if (mine && (server.speed !== 'normal' || server.answers(op))) await wait(SPEEDS[server.speed] || 250, signal)
    const init_ = init?.body !== undefined || !(input instanceof Request) ? init : { body: await input.clone().text() }
    return server.answer(path, bodyOf(init_)) ?? realFetch(input, init)
  }

  if (navigator.credentials) {
    const real = navigator.credentials.get.bind(navigator.credentials)
    const replaced = replaceMethod(navigator, 'credentials', 'get', async (options?: CredentialRequestOptions) => {
      const outcome = server.dialog(debugLink.page?.step === 'second' ? 'second-passkey' : 'passkey', ['cancel'])
      if (outcome === null) return real(options)
      await wait(700, options?.signal)
      if (outcome === 'cancel') throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError')
      return credential()
    })
    if (!replaced) console.warn('Debug panel: the passkey dialog is locked by the browser or an extension, so the real one opens.')
  }

  if (navigator.geolocation) {
    const real = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation)
    const replaced = replaceMethod(navigator, 'geolocation', 'getCurrentPosition', (done: PositionCallback, failed?: PositionErrorCallback | null, options?: PositionOptions) => {
      const outcome = server.dialog('location', ['blocked'])
      if (outcome === null) return real(done, failed, options)
      setTimeout(() => {
        if (outcome === 'blocked') failed?.({ code: 1, message: 'denied' } as GeolocationPositionError)
        else done({ coords: { latitude: 0, longitude: 0, accuracy: 10 }, timestamp: Date.now() } as GeolocationPosition)
      }, 400)
    })
    if (!replaced) console.warn('Debug panel: the location is locked by the browser or an extension, so the real one is asked for.')
  }
  return server
}
