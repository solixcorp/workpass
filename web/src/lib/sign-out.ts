import type { QueryClient } from '@tanstack/react-query'
import { ApiError, apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { applicationsQuery } from '@/lib/queries'

/**
 * Signing out of WorkPass and, where possible, of the SAML apps opened with this session.
 *
 * Two server calls end a session, and each does something the other cannot do afterwards:
 *   /api/auth/sign-out       tells the OIDC apps (back-channel logout), revokes their tokens, writes the audit entry.
 *   /api/saml/slo/idp        hands out the signed logout addresses of the SAML apps, then deletes the session
 *                            directly, so none of the above happens for it any more.
 * After the first the second has no session to work with, so no order keeps both. The ordinary sign-out is
 * therefore always made, and the SAML one goes before it only for a person who has SAML apps and no OIDC app
 * that would miss its notice. Once the SAML route ends the session through Better Auth (as src/wsfed/routes.ts
 * does), `oidcAppsSignedIn` can go.
 *
 * Every step but the ordinary sign-out may fail or be slow without changing anything for the person.
 */

/** Finding out whether the SAML step is wanted. */
const LOOK_LIMIT = 1_500
const SAML_LIMIT = 4_000
/** All apps are told at once, and get this long together. */
export const APPS_LIMIT = 2_500
const END_LIMIT = 12_000

const WORKPASS_SLUG = 'workpass-dashboard'

export type SignOutSteps = {
  samlApps(signal: AbortSignal): Promise<boolean>
  oidcAppsSignedIn(signal: AbortSignal): Promise<boolean>
  /** Ends the session and returns the addresses to call. Rejects when the session may still be there. */
  endForSaml(signal: AbortSignal): Promise<string[]>
  end(signal: AbortSignal): Promise<void>
  tell(address: string): Promise<void>
}

type Timer = { set(run: () => void, ms: number): unknown; clear(timer: unknown): void }
const browserTimer: Timer = { set: (run, ms) => setTimeout(run, ms), clear: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>) }

/** Rejects when the time is over, whether or not the work listens to the signal. */
function within<T>(ms: number, work: (signal: AbortSignal) => Promise<T>, timer: Timer): Promise<T> {
  const controller = new AbortController()
  return new Promise<T>((resolve, reject) => {
    const limit = timer.set(() => {
      controller.abort()
      reject(new Error('Timed out'))
    }, ms)
    work(controller.signal)
      .then(resolve, reject)
      .finally(() => timer.clear(limit))
  })
}

/** Rejects only when the person may still be signed in. */
export async function signOutEverywhere(steps: SignOutSteps, timer: Timer = browserTimer): Promise<void> {
  const wanted = await within(
    LOOK_LIMIT,
    async (signal) => (await steps.samlApps(signal)) && !(await steps.oidcAppsSignedIn(signal)),
    timer,
  ).catch(() => false)
  const addresses = wanted ? await within(SAML_LIMIT, steps.endForSaml, timer).catch(() => null) : null
  const told = within(APPS_LIMIT, () => Promise.allSettled((addresses ?? []).map(steps.tell)), timer).catch(() => undefined)
  // Also after the SAML step: it clears every cookie of the session, not only the main one.
  await within(END_LIMIT, steps.end, timer).catch((cause: unknown) => {
    if (addresses === null) throw cause
  })
  await told
}

/**
 * Calls an app's logout address without leaving this page. As an image, because the page's Content-Security-Policy
 * lets images come from anywhere and frames from nowhere; what comes back is not an image and is dropped.
 */
function callAddress(address: string): Promise<void> {
  return new Promise((resolve) => {
    const image = new Image()
    image.referrerPolicy = 'no-referrer'
    image.onload = image.onerror = () => resolve()
    image.src = address
  })
}

export function signOutSteps(queryClient: QueryClient): SignOutSteps {
  return {
    samlApps: async () => (await queryClient.ensureQueryData(applicationsQuery)).some((app) => app.protocol === 'saml'),
    oidcAppsSignedIn: async (signal) => {
      const { apps } = await apiFetch<{ apps: Array<{ slug: string | null; activeTokens: number }> }>('/api/me/connected-apps', { signal })
      // WorkPass is an OIDC app of its own; its token ends with the session.
      return apps.some((app) => app.slug !== WORKPASS_SLUG && app.activeTokens > 0)
    },
    endForSaml: async (signal) => {
      try {
        const { targets } = await apiFetch<{ targets: Array<{ redirectUrl: string }> }>('/api/saml/slo/idp', { method: 'POST', signal })
        return targets.map((target) => target.redirectUrl)
      } catch (cause) {
        // SAML signing is not set up. The server has ended the session all the same.
        if (cause instanceof ApiError && cause.status === 503) return []
        throw cause
      }
    },
    end: async (signal) => {
      const { error } = await authClient.signOut({ fetchOptions: { signal } })
      // 401: there is no session any more, which is what was asked for.
      if (error && error.status !== 401) throw new Error(error.message ?? 'Sign-out failed')
    },
    tell: callAddress,
  }
}
