import Fingerprint, { withoutDefault } from '@fingerprint/agent'
import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

export type LoginConfig = {
  app: { id: string; name: string; signInTitle: string; icon: string | null }
  /** `logo` is the image's address, or null when the organization has none. */
  organization: { name: string; logo?: string | null }
  /** `keepSignedIn`: the server can keep a sign-in on this device; absent until it does. */
  login: { passkey: boolean; keepSignedIn?: boolean }
  /**
   * `fallback`: this month's Fingerprint allowance is used up by the server's own count, so the device is checked
   * with the open-source library instead. Only the server says so; the page never decides it by itself.
   */
  fingerprint: { publicKey: string; region: 'us' | 'eu' | 'ap'; endpoint: string | null; fallback?: boolean } | null
}

export const loginConfigQuery = queryOptions({
  queryKey: ['login-config'],
  queryFn: () => apiFetch<LoginConfig>('/api/config/login'),
  staleTime: Infinity,
})

// The agent needs about a second after start() to collect its signals.
const WARM_UP_MS = 1100
const GET_TIMEOUT_MS = 8000

type Agent = ReturnType<typeof Fingerprint.start>

let started: { agent: Agent; readyAt: number } | null = null

/**
 * Loads the agent; safe to call repeatedly, and free: only `get()` is an identification. It is third-party code
 * running in the sign-in origin, so callers start it only once a secret is out of the page (see
 * fingerprintEventId), never when the screen opens. The one exception is the location step of the sign-in: it
 * comes before the password, so where it is asked for the agent is already there when one is typed.
 */
export function startFingerprint(config: LoginConfig['fingerprint']): void {
  // The CSP admits only the custom subdomain, so without one the agent could not load anyway. In the fallback
  // Fingerprint would only refuse.
  if (!config?.endpoint || config.fallback || started) return
  try {
    started = {
      agent: Fingerprint.start({
        apiKey: config.publicKey,
        region: config.region,
        // Only the workspace's own subdomain: no fallback to Fingerprint's public CDN or API,
        // which web/public/_headers does not allow.
        endpoints: withoutDefault([config.endpoint]),
      }),
      readyAt: Date.now() + WARM_UP_MS,
    }
  } catch {
    started = null
  }
}

/** Loads the agent ahead of an identification the person has already asked for (the passkey dialog). Free. */
export const prepareDeviceCheck = (config: LoginConfig['fingerprint']): void => startFingerprint(config)

/** The agent's codes for "not now, for plan or rate reasons" (src/security/device-check-usage.ts holds the same). */
const REFUSED = new Set(['subscription_not_active', 'subscription_restricted', 'subscription_not_found', 'environment_restricted', 'too_many_requests'])
let told = false

/** Says once per page that Fingerprint refused: a hint for the administrators, which changes nothing here. */
function tellRefused(error: unknown): void {
  // The agent's FingerprintError, by its documented shape.
  const code = error instanceof Error && error.name === 'FingerprintError' ? (error as Error & { code?: unknown }).code : undefined
  if (told || typeof code !== 'string' || !REFUSED.has(code)) return
  told = true
  void apiFetch('/api/config/login/device-check-refused', { method: 'POST', body: JSON.stringify({ code }) }).catch(() => undefined)
}

/**
 * One identification event id for a sensitive action. Each call is a billed identification and the server takes
 * each event id once, so call it only where the server wants one, as late as possible. Returns null when the agent
 * is off, fails, or the month's allowance is used up; the backend then decides according to its rules.
 *
 * The first call loads the agent and waits out its warm-up.
 */
export async function fingerprintEventId(
  config: LoginConfig['fingerprint'],
  action: string,
  linkedId?: string,
): Promise<string | null> {
  if (!config || config.fallback) return null
  startFingerprint(config)
  if (!started) return null
  const wait = started.readyAt - Date.now()
  if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait))
  try {
    const result = await started.agent.get({
      timeout: GET_TIMEOUT_MS,
      tags: { action },
      ...(linkedId ? { linkedId } : {}),
    })
    return result.event_id
  } catch (error) {
    tellRefused(error)
    return null
  }
}

let open: Promise<string | null> | null = null

/**
 * The open-source FingerprintJS id of this browser, for the fallback only. Bundled with the app and loaded from
 * this origin on first use, never from a CDN, with its usage-statistics request switched off. It is computed here
 * and can be forged, so the server takes it as the browser's word and nothing more.
 */
export function openBrowserId(): Promise<string | null> {
  open ??= import('@fingerprintjs/fingerprintjs')
    .then(({ load }) => load({ monitoring: false }))
    .then((agent) => agent.get())
    .then((result) => (/^[0-9a-f]{32}$/.test(result.visitorId) ? result.visitorId : null))
    .catch(() => null)
  return open
}

/** What a sign-in request carries about the device: a Fingerprint event, or in the fallback the open-source id. */
export type DeviceProof = { event_id: string } | { browser_id: string }

export async function deviceProof(config: LoginConfig['fingerprint'], action: string, linkedId?: string): Promise<DeviceProof | null> {
  if (!config) return null
  if (config.fallback) {
    const id = await openBrowserId()
    return id ? { browser_id: id } : null
  }
  const id = await fingerprintEventId(config, action, linkedId)
  return id ? { event_id: id } : null
}
