import { ApiError, apiFetch } from '@/lib/api'
import { readShortCode, SHORT_CODE_ALPHABET, SHORT_CODE_LENGTH } from '@/lib/short-code'

/**
 * The link of a mail about a risky sign-in, `/sign-out#<token>`, or of a text message, `/t/<code>`: it
 * signs the account out on every device (src/security/sign-out-link.ts). Nobody has to be signed in to use it.
 */
export type SignOutLinkState =
  | 'done'
  /** The link did its work before; nothing ran this time. */
  | 'again'
  | 'invalid'
  | 'rate_limited'
  | 'unavailable'
  /** No answer came, so it may or may not have happened. */
  | 'offline'

/** What the same link can still do when it is sent again. */
export const canRetry = (state: SignOutLinkState) => state === 'rate_limited' || state === 'unavailable' || state === 'offline'

const NO_ANSWER_AFTER = 20_000

/** The token in the address, or null. What a mail or message app hung on behind it (a full stop, a bracket) is left out. */
export function signOutToken(hash: string): string | null {
  return hash.match(/^#([\w-]{22})(?![\w-])/)?.[1] ?? null
}

/** Only the server's own yes counts as signed out, not just any answer with status 200. */
export function answeredState(body: unknown): SignOutLinkState {
  const { ok, again } = (body ?? {}) as { ok?: unknown; again?: unknown }
  if (ok !== true || typeof again !== 'boolean') return 'unavailable'
  return again ? 'again' : 'done'
}

export function refusedState(error: unknown): SignOutLinkState {
  if (!(error instanceof ApiError)) return 'offline'
  if (error.status === 429) return 'rate_limited'
  // By its code: a 404 without it says that the address is unknown, not the link.
  return (error.body as { code?: unknown } | null)?.code === 'invalid_link' ? 'invalid' : 'unavailable'
}

export function sendSignOutLink(token: string): Promise<SignOutLinkState> {
  return apiFetch<unknown>('/api/sign-out-link', {
    method: 'POST',
    body: JSON.stringify({ token }),
    signal: AbortSignal.timeout(NO_ANSWER_AFTER),
  }).then(answeredState, refusedState)
}

/** The text message's short link, `/t/<code>`: the code goes in the body like the mail's token. */
export function sendShortSignOut(code: string): Promise<SignOutLinkState> {
  return apiFetch<unknown>('/api/sign-out-link', {
    method: 'POST',
    body: JSON.stringify({ code }),
    signal: AbortSignal.timeout(NO_ANSWER_AFTER),
  }).then(answeredState, refusedState)
}

/** What was under `/t/` when the page loaded. `code` is null when that was no code. */
export type TakenCode = { code: string | null }

/**
 * Takes the code out of `/t/<code>` and leaves `/t` in the address bar and the history. Whatever a message
 * app hung on behind it (a full stop, a bracket) is left out. Null on any other address.
 */
export function takeShortCode(location: Pick<Location, 'pathname'>, history: Pick<History, 'replaceState' | 'state'>): TakenCode | null {
  const rest = location.pathname.match(/^\/t\/(.*)$/)?.[1]
  if (rest === undefined) return null
  history.replaceState(history.state, '', '/t')
  const code = rest.match(new RegExp(`^([${SHORT_CODE_ALPHABET}${SHORT_CODE_ALPHABET.toLowerCase()}]{${SHORT_CODE_LENGTH}})(?![A-Za-z0-9])`))?.[1]
  return { code: code ? readShortCode(code) : null }
}

/**
 * Taken as this module is first evaluated, while the router is still being built: before the router,
 * the page or any script reads the address, so the code reaches no later history entry or beacon.
 */
export const shortCodeAtStart: TakenCode | null = typeof window === 'undefined' ? null : takeShortCode(window.location, window.history)
