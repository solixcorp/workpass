import Fingerprint, { withoutDefault } from '@fingerprint/agent'
import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

export type LoginConfig = {
  app: { id: string; name: string; signInTitle: string; icon: string | null }
  /** `logo` is the image's address, or null when the organization has none. */
  organization: { name: string; logo?: string | null }
  /** `keepSignedIn`: the server can keep a sign-in on this device; absent until it does. */
  login: { passkey: boolean; keepSignedIn?: boolean }
  fingerprint: { publicKey: string; region: 'us' | 'eu' | 'ap'; endpoint: string | null } | null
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
 * Loads the agent on first use; safe to call repeatedly. It is third-party code
 * running in the sign-in origin, so callers start it only once a secret is out
 * of the page (see fingerprintEventId), never when the screen opens. The one
 * exception is the location step of the sign-in: it comes before the password,
 * so where it is asked for the agent is already there when one is typed.
 */
function startFingerprint(config: LoginConfig['fingerprint']): void {
  // The CSP admits only the custom subdomain, so without one the agent could not load anyway.
  if (!config?.endpoint || started) return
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

/**
 * One identification event id for a sensitive action. Event ids are single use
 * on the server, so call this once per login request. Returns null when the
 * agent is off or fails; the backend then decides according to its mode.
 *
 * The first call loads the agent and waits out its warm-up. On the sign-in
 * screen that call comes after the password has been taken out of the form,
 * which is as late as it can be: the server wants the event id with
 * /api/opaque/auth/start and with the passkey verification.
 */
export async function fingerprintEventId(
  config: LoginConfig['fingerprint'],
  action: string,
  linkedId?: string,
): Promise<string | null> {
  if (!config) return null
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
  } catch {
    return null
  }
}
