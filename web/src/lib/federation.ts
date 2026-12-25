import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch, NetworkError } from '@/lib/api'

/** An outside service whose accounts may sign in here. */
export type FederationProvider = { slug: string; name: string; kind: string; loginUrl: string }

const LOOKUP_LIMIT = 2000

const usable = (provider: FederationProvider | null | undefined): provider is FederationProvider =>
  typeof provider?.name === 'string' && typeof provider.loginUrl === 'string' && /^\/auth\/federation\/(?:saml\/)?[A-Za-z0-9_-]{1,64}\/start$/.test(provider.loginUrl)

/** The two kinds of outside service have their own addresses on the server; a person sees one list. */
const KINDS = ['/api/federation', '/api/federation/saml']

export const federationProvidersQuery = queryOptions({
  queryKey: ['federation', 'providers'],
  queryFn: async () => {
    const lists = await Promise.allSettled(KINDS.map((base) => apiFetch<{ providers?: FederationProvider[] }>(`${base}/providers`)))
    // One kind that cannot be read does not take the other away.
    return lists.flatMap((list) => (list.status === 'fulfilled' ? (list.value?.providers ?? []) : [])).filter(usable)
  },
  staleTime: 60_000,
})

/** The other ways in that an administrator can turn on. Not being able to tell is the same as off. */
export const signInExtrasQuery = queryOptions({
  queryKey: ['federation', 'extras'],
  queryFn: async () => {
    const on = (path: string) => apiFetch<{ enabled?: boolean }>(path).then((body) => body?.enabled === true, () => false)
    const [smartCard, registration] = await Promise.all([on('/api/x509/status'), on('/api/registration/config')])
    return { smartCard, registration }
  },
  staleTime: 60_000,
})

/**
 * The service the address's domain belongs to. It says nothing about whether the address has an account.
 * Only a recommendation hangs on it, so not being able to tell, or not in time, is the same as none.
 */
export async function federationFor(email: string): Promise<FederationProvider | null> {
  const signal = AbortSignal.timeout(LOOKUP_LIMIT)
  const answers = await Promise.allSettled(
    KINDS.map((base) => apiFetch<{ provider?: FederationProvider | null }>(`${base}/lookup?email=${encodeURIComponent(email)}`, { signal })),
  )
  return answers.map((answer) => (answer.status === 'fulfilled' ? answer.value?.provider : null)).find(usable) ?? null
}

/** Where the sign-in with a service begins; it ends at `returnTo`, a path of this site. */
export const federationStart = (provider: FederationProvider, returnTo: string) => `${provider.loginUrl}?redirect=${encodeURIComponent(returnTo)}`

/**
 * Asks whether the start address would lead on to the service. Opening it while it cannot would show the
 * person a page of code; an answer that is no redirect is thrown like any other refused request.
 */
export async function checkFederationStart(address: string, signal: AbortSignal): Promise<void> {
  let response: Response
  try {
    response = await fetch(address, { credentials: 'same-origin', redirect: 'manual', signal })
  } catch (error) {
    throw error instanceof DOMException && error.name === 'AbortError' ? error : new NetworkError(error)
  }
  if (response.type === 'opaqueredirect') return
  // A refusal in JSON keeps its body, so that the screen can tell why.
  const body: unknown = /^application\/json\b/i.test(response.headers.get('Content-Type') ?? '') ? await response.json().catch(() => null) : null
  const error = (body as { error?: unknown } | null)?.error
  throw new ApiError(response.status, typeof error === 'string' && error ? error : `Request failed (${response.status})`, body, response.headers)
}

/** Where the sign-in with a smart card begins. */
export const smartCardStart = (returnTo: string) => `/auth/x509/start?redirect=${encodeURIComponent(returnTo)}`

// ── Back at the sign-in without having been let in, or put out ─────────────────────────────────────
// The server only says "denied" or "oauth" and forgets where the person was going, so this tab remembers it.

const LEFT_FOR = 'wp.federation.return'
const REFUSED = 'wp.federation.denied'
const KEPT_MS = 10 * 60_000

type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>
const tab = (): Store => window.sessionStorage

function take(store: () => Store, key: string, now: number): string | null {
  try {
    const { value, at } = JSON.parse(store().getItem(key) ?? 'null') as { value: string; at: number }
    store().removeItem(key)
    return now - at < KEPT_MS ? value : null
  } catch {
    return null
  }
}

function keep(store: () => Store, key: string, value: string, now: number): void {
  try {
    store().setItem(key, JSON.stringify({ value, at: now }))
  } catch {
    /* storage unavailable: the sign-in just starts from the portal */
  }
}

export const rememberReturn = (returnTo: string, store = tab, now = Date.now()) => keep(store, LEFT_FOR, returnTo, now)

/** What the server says in the address: `denied` is about the account, `oauth` about the request itself. */
export type LoginRedirectError = 'denied' | 'oauth'

/** The server may also end the session after a network change or too many incorrect codes. */
export type SignInRefusal = LoginRedirectError | 'moved' | 'challenge_terminated' | 'too_many_misses'

/** The person was not let in: where to start the sign-in again. The next screen says why. */
export function signInRefused(why: SignInRefusal, store = tab, now = Date.now()): string | null {
  keep(store, REFUSED, why, now)
  return take(store, LEFT_FOR, now)
}

/** Why the last sign-in was refused, if this one follows such a one. Says so once. */
export function takeRefused(store = tab, now = Date.now()): SignInRefusal | null {
  const why = take(store, REFUSED, now)
  return why === 'denied' || why === 'oauth' || why === 'moved' || why === 'challenge_terminated' || why === 'too_many_misses' ? why : null
}

/** A name as a button can hold it. */
export const shortName = (name: string) => (name.length > 20 ? `${name.slice(0, 19).trimEnd()}…` : name)
