import { ApiError, apiFetch } from '@/lib/api'
import type { LoginConfig } from '@/lib/fingerprint'
import { opaqueConfirmPassword } from '@/lib/opaque'

/** The reasons for a second factor that a trusted browser takes away. Any other one, also an unknown one, is a risk. */
const ORDINARY = new Set(['mfa_required', 'mfa_enrolled', 'untrusted_device'])

/** The sign-in waits this long at most. */
const TRUST_LIMIT = 3_000

/** Whether "trust this browser" is worth asking at a second-factor step, and could be done after it. */
export function mayOfferTrust({
  reasons,
  fingerprint,
  passwordHeld,
  administrator,
}: {
  /** Why the server wants the second factor; absent when it is an app that does. */
  reasons: readonly string[] | undefined
  fingerprint: LoginConfig['fingerprint']
  /** The server wants the password once more; only the one just typed can be used. */
  passwordHeld: boolean
  /** Never let off the second factor. Not known counts as no. */
  administrator: boolean
}): boolean {
  // Without an endpoint of its own the device check cannot run, and the server asks for its answer. In the
  // fallback there is no verified device to trust.
  if (!passwordHeld || administrator || !fingerprint?.endpoint || fingerprint.fallback) return false
  return Boolean(reasons?.length) && reasons!.every((reason) => ORDINARY.has(reason))
}

/** This session's device, named the way the server names it everywhere else. */
async function deviceLabel(signal: AbortSignal): Promise<string | undefined> {
  const { sessions } = await apiFetch<{ sessions: Array<{ current: boolean; label: string }> }>('/api/security/sessions/overview', { signal })
  return sessions.find((session) => session.current)?.label
}

/**
 * Registers this browser as trusted, right after the second factor. Says whether it worked and never
 * fails: the sign-in goes on either way. When the time is over, or `signal` gives the sign-in up,
 * everything still running stops, so that nothing holds on to the password.
 */
export async function trustThisBrowser({
  password,
  eventId,
  signal,
  limit = TRUST_LIMIT,
}: {
  password: string
  /**
   * A new event of the device check; the server takes each one once. Asked for only when the server has no
   * check of this sign-in to go by (it answers 409 `device_check_needed`).
   */
  eventId: () => Promise<string | null>
  signal: AbortSignal
  limit?: number
}): Promise<boolean> {
  if (signal.aborted) return false
  const controller = new AbortController()
  const stop = () => controller.abort()
  const timer = setTimeout(stop, limit)
  signal.addEventListener('abort', stop, { once: true })
  const over = new Promise<false>((resolve) => controller.signal.addEventListener('abort', () => resolve(false), { once: true }))

  const register = async () => {
    const [confirmed, label] = await Promise.all([
      opaqueConfirmPassword(password, controller.signal),
      deviceLabel(controller.signal).catch(() => undefined),
    ])
    if (confirmed !== 'ok' || controller.signal.aborted) return false
    const send = (event?: string) =>
      apiFetch('/api/security/trusted-devices', {
        method: 'POST',
        signal: controller.signal,
        body: JSON.stringify({ ...(event ? { event_id: event } : {}), ...(label ? { label } : {}) }),
      })
    // The sign-in's own check of this browser, minutes ago, is what the server trusts; a new one only when it has none.
    try {
      await send()
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 409 || (error.body as { code?: unknown } | null)?.code !== 'device_check_needed') throw error
      const event = await eventId()
      if (!event || controller.signal.aborted) return false
      await send(event)
    }
    return true
  }
  try {
    return await Promise.race([register().catch(() => false), over])
  } finally {
    clearTimeout(timer)
    signal.removeEventListener('abort', stop)
    controller.abort()
  }
}
