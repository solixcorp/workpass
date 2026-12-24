import { ApiError, apiFetch } from '@/lib/api'
import type { StepUpUi } from '@/lib/step-up'
import {
  getOpaqueConfig,
  KE2,
  OpaqueClient,
  OpaqueID,
  ScryptMemHardFn,
} from '@cloudflare/opaque-ts'

// Must match the server suite in src/auth/opaque.ts.
const config = getOpaqueConfig(OpaqueID.OPAQUE_P256)

export function toWire(bytes: number[]): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

export function fromWire(wire: string): number[] {
  const binary = atob(wire.replace(/-/g, '+').replace(/_/g, '/'))
  return Array.from(binary, (char) => char.charCodeAt(0))
}

export function normalizeIdentifier(identifier: string): string {
  return identifier.trim().toLowerCase()
}

export type StepUpRequirement = {
  required: true
  methods: string[]
  reasons?: string[]
  expiresAt: string | null
  ui: StepUpUi
}

export type OpaqueSignInResult =
  | { status: 'ok'; stepUp: StepUpRequirement | null }
  // Wrong password, unknown account and unenrolled account are deliberately
  // one outcome: the server answers all three identically.
  | { status: 'invalid_credentials' }
  // A code from the authenticator app is wanted too. `passwordHeld`: the password itself was right;
  // otherwise it was not looked at.
  | { status: 'authenticator_required'; passwordHeld: boolean }
  | { status: 'rate_limited'; retryAfter: number | null; message?: string }
  | { status: 'denied' | 'location_denied'; trace: string | null }
  | { status: 'unavailable' }

/** How a request is sent: the sign-in screen puts each one on its clock (lib/attempt.ts). */
export type Send = <T>(request: (signal: AbortSignal) => Promise<T>) => Promise<T>

async function postJson(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  return await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body),
    signal,
  })
}

const wantsAuthenticator = (error: ApiError) => (error.body as { code?: unknown } | null)?.code === 'authenticator_required'

/**
 * OPAQUE (RFC 9807) password sign-in. The password is consumed only by the
 * local OPAQUE client; the requests carry KE1/KE3 protocol messages, never the
 * password or anything derived from it. The session arrives as an HttpOnly
 * cookie on the finish response; the response token is ignored on purpose.
 *
 * Each call is a whole new exchange, so it is also what a retry repeats. A
 * request that failed (no connection, a server error) is thrown, not returned.
 */
export async function opaqueSignIn(
  identifier: string,
  password: string,
  { send, fingerprintEventId, rememberMe, authenticatorCode }: { send: Send; fingerprintEventId?: string | null; rememberMe?: boolean; authenticatorCode?: string },
): Promise<OpaqueSignInResult> {
  const username = normalizeIdentifier(identifier)
  const client = new OpaqueClient(config, ScryptMemHardFn)
  const ke1 = await client.authInit(password)
  if (ke1 instanceof Error) return { status: 'unavailable' }

  let start: { ke2: string; serverIdentity: string; transcriptId: string }
  try {
    start = await send((signal) =>
      apiFetch('/api/opaque/auth/start', {
        method: 'POST',
        signal,
        body: JSON.stringify({
          username,
          ke1: toWire(ke1.serialize()),
          ...(fingerprintEventId ? { fingerprint: { event_id: fingerprintEventId } } : {}),
          ...(authenticatorCode === undefined ? {} : { authenticatorCode }),
        }),
      }),
    )
  } catch (error) {
    if (!(error instanceof ApiError) || error.status >= 500) throw error
    if (wantsAuthenticator(error)) return { status: 'authenticator_required', passwordHeld: false }
    return error.status === 429 ? { status: 'rate_limited', retryAfter: error.retryAfter, ...(error.codeLocked ? { message: error.message } : {}) } : { status: 'unavailable' }
  }

  const ke2 = KE2.deserialize(config, fromWire(start.ke2))
  // Bind the identity the user typed, never one supplied by the server.
  const finished = await client
    .authFinish(ke2, start.serverIdentity, username)
    .catch((error: unknown) => (error instanceof Error ? error : new Error('OPAQUE finish failed')))
  if (finished instanceof Error) return { status: 'invalid_credentials' }

  try {
    const body = await send((signal) =>
      apiFetch<{ stepUpChallenge?: StepUpRequirement } | null>('/api/opaque/auth/finish', {
        method: 'POST',
        signal,
        body: JSON.stringify({
          username,
          ke3: toWire(finished.ke3.serialize()),
          transcriptId: start.transcriptId,
          ...(rememberMe === undefined ? {} : { rememberMe }),
        }),
      }),
    )
    return { status: 'ok', stepUp: body?.stepUpChallenge?.required ? body.stepUpChallenge : null }
  } catch (error) {
    if (!(error instanceof ApiError) || error.status >= 500) throw error
    if (error.status === 401) return { status: 'invalid_credentials' }
    if (error.status === 429) return { status: 'rate_limited', retryAfter: error.retryAfter, ...(error.codeLocked ? { message: error.message } : {}) }
    if (error.status !== 403) return { status: 'unavailable' }
    if (wantsAuthenticator(error)) return { status: 'authenticator_required', passwordHeld: true }
    // The place is only named once the password proved right.
    const { code } = (error.body ?? {}) as { code?: string }
    return { status: code === 'location_denied' ? 'location_denied' : 'denied', trace: error.trace }
  }
}

export type PasswordConfirmResult = 'ok' | 'invalid' | 'rate_limited' | 'no_password' | 'unavailable'

/**
 * Re-proves the signed-in user's password over the same OPAQUE exchange as
 * sign-in, without issuing a session. The server records the proof against
 * the current session for a short window.
 */
export async function opaqueConfirmPassword(password: string, signal?: AbortSignal): Promise<PasswordConfirmResult> {
  const client = new OpaqueClient(config, ScryptMemHardFn)
  const ke1 = await client.authInit(password)
  if (ke1 instanceof Error) return 'unavailable'

  const startResponse = await postJson('/api/mfa/gate/password/start', { ke1: toWire(ke1.serialize()) }, signal).catch(() => null)
  if (!startResponse) return 'unavailable'
  if (startResponse.status === 429) return 'rate_limited'
  if (startResponse.status === 409) return 'no_password'
  if (!startResponse.ok) return 'unavailable'
  const start = (await startResponse.json()) as {
    ke2: string
    credentialIdentifier: string
    serverIdentity: string
    transcriptId: string
  }

  const finished = await client
    .authFinish(KE2.deserialize(config, fromWire(start.ke2)), start.serverIdentity, start.credentialIdentifier)
    .catch((error: unknown) => (error instanceof Error ? error : new Error('OPAQUE finish failed')))
  if (finished instanceof Error) return 'invalid'

  const finishResponse = await postJson('/api/mfa/gate/password/finish', {
    ke3: toWire(finished.ke3.serialize()),
    transcriptId: start.transcriptId,
  }, signal).catch(() => null)
  if (!finishResponse) return 'unavailable'
  if (finishResponse.status === 401) return 'invalid'
  if (finishResponse.status === 429) return 'rate_limited'
  return finishResponse.ok ? 'ok' : 'unavailable'
}
