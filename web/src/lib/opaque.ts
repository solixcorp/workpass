import { ApiError, apiFetch, clientUnidentified } from '@/lib/api'
import type { StepUpUi } from '@/lib/step-up'
import type { DeviceProof } from '@/lib/fingerprint'
import { opaqueLoginClient } from '../../../src/auth/opaque-login-hint'
import { addOfferedNameRecords, proofOf, type NameOffer, type NameProof } from '../../../src/auth/opaque-name-client'
import { notePasswordRefusal } from './password-wait'
import {
  getOpaqueConfig,
  KE2,
  OpaqueClient,
  OpaqueID,
  RegistrationResponse,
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
  trustable: boolean
  expiresAt: string | null
  ui: StepUpUi
}

export type OpaqueSignInResult =
  // `afterChallenge`: with a second factor owed, run it with the same password once that factor is
  // through, from whatever answered the challenge; it adds the records of the account's other names.
  | { status: 'ok'; stepUp: StepUpRequirement | null; afterChallenge?: (password: string) => Promise<void> }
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

/** One OPAQUE registration per name, each under that name. */
export async function registerUnderNames<T extends { credentialIdentifier: string; registrationResponse: string }>(
  password: string,
  names: string[],
  start: (registrations: Array<{ credentialIdentifier: string; registrationRequest: string }>) => Promise<{ serverIdentity: string; registrations: T[] }>,
): Promise<Array<{ credentialIdentifier: string; record: string }> | null> {
  const clients = names.map(() => new OpaqueClient(config, ScryptMemHardFn))
  const requests: Array<{ serialize(): number[] }> = []
  for (const client of clients) {
    const request = await client.registerInit(password)
    if (request instanceof Error) return null
    requests.push(request)
  }
  const started = await start(names.map((credentialIdentifier, index) => ({ credentialIdentifier, registrationRequest: toWire(requests[index]!.serialize()) })))
  const records = []
  for (const registration of started.registrations) {
    const client = clients[names.indexOf(registration.credentialIdentifier)]
    if (!client) return null
    const finished = await client.registerFinish(RegistrationResponse.deserialize(config, fromWire(registration.registrationResponse)), started.serverIdentity, registration.credentialIdentifier)
    if (finished instanceof Error) return null
    records.push({ credentialIdentifier: registration.credentialIdentifier, record: toWire(finished.record.serialize()) })
  }
  return records.length === names.length ? records : null
}

/**
 * Gives the names the server offered a record made from the password just
 * proved (and that proof's blind and blinded password), so each can be signed in with without being
 * linkable to the others. A failure leaves them for the next sign-in.
 */
async function addNameRecords(password: string, proof: NameProof | null, offer: NameOffer | null | undefined): Promise<void> {
  if (!offer || typeof offer.ticket !== 'string' || !Array.isArray(offer.credentialIdentifiers) || offer.credentialIdentifiers.length === 0) return
  try {
    await addOfferedNameRecords(config, password, proof, offer, (path, body) => apiFetch(path, { method: 'POST', body: JSON.stringify(body) }))
  } catch {
    // Each name keeps its way in through the next sign-in.
  }
}

/** The offer a sign-in that owed a second factor could not make, asked for once that factor is through. */
async function addNamesAfterChallenge(password: string, proof: NameProof | null): Promise<void> {
  if (!proof) return
  const answer = await apiFetch<{ signInNames?: NameOffer } | null>('/api/opaque/names/offer', { method: 'POST', body: '{}' }).catch(() => null)
  await addNameRecords(password, proof, answer?.signInNames)
}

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
  { send, deviceProof, rememberMe, authenticatorCode }: {
    send: Send
    /** Asked only once the password proved right here, so a wrong one costs no identification. */
    deviceProof?: () => Promise<DeviceProof | null>
    rememberMe?: boolean
    authenticatorCode?: string
  },
): Promise<OpaqueSignInResult> {
  const username = normalizeIdentifier(identifier)
  const client = opaqueLoginClient(config)
  const ke1 = await client.start(password)
  if (ke1 instanceof Error) return { status: 'unavailable' }

  let start: { ke2: string; serverIdentity: string; transcriptId: string; loginHint?: string }
  try {
    start = await send((signal) =>
      apiFetch('/api/opaque/auth/start', {
        method: 'POST',
        signal,
        body: JSON.stringify({
          username,
          loginHint: true,
          ke1: toWire(ke1.serialize()),
          ...(authenticatorCode === undefined ? {} : { authenticatorCode }),
        }),
      }),
    )
  } catch (error) {
    // Not about the password: the caller says why (lib/api.ts clientUnidentified).
    if (!(error instanceof ApiError) || error.status >= 500 || clientUnidentified(error)) throw error
    if (wantsAuthenticator(error)) return { status: 'authenticator_required', passwordHeld: false }
    return error.status === 429 ? { status: 'rate_limited', retryAfter: error.retryAfter, ...(error.codeLocked ? { message: error.message } : {}) } : { status: 'unavailable' }
  }

  const ke2 = KE2.deserialize(config, fromWire(start.ke2))
  const hint = start.loginHint ? Uint8Array.from(fromWire(start.loginHint)) : undefined
  const finished = await client.finish(ke2, start.serverIdentity, username, start.transcriptId, hint)
  if (finished instanceof Error) return { status: 'invalid_credentials' }
  const proof = deviceProof ? await deviceProof() : null

  try {
    const body = await send((signal) =>
      apiFetch<{ stepUpChallenge?: StepUpRequirement; signInNames?: NameOffer } | null>('/api/opaque/auth/finish', {
        method: 'POST',
        signal,
        body: JSON.stringify({
          username,
          ke3: toWire(finished.ke3.serialize()),
          transcriptId: start.transcriptId,
          ...(proof ? { fingerprint: proof } : {}),
          ...(rememberMe === undefined ? {} : { rememberMe }),
        }),
      }),
    )
    const nameProof = client.proof()
    await addNameRecords(password, nameProof, body?.signInNames)
    const stepUp = body?.stepUpChallenge?.required ? body.stepUpChallenge : null
    if (!stepUp) return { status: 'ok', stepUp }
    // Names wait for the second factor; the caller keeps the password in memory until then.
    return { status: 'ok', stepUp, afterChallenge: (held: string) => addNamesAfterChallenge(held, nameProof) }
  } catch (error) {
    if (!(error instanceof ApiError) || error.status >= 500 || clientUnidentified(error)) throw error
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
  const proof = proofOf(client, ke1)

  const startResponse = await postJson('/api/mfa/gate/password/start', { ke1: toWire(ke1.serialize()) }, signal).catch(() => null)
  if (!startResponse) return 'unavailable'
  if (startResponse.status === 429) return notePasswordRefusal(startResponse).then(() => 'rate_limited' as const)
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
  if (finishResponse.status === 429) return notePasswordRefusal(finishResponse).then(() => 'rate_limited' as const)
  if (!finishResponse.ok) return 'unavailable'
  // Before 'ok': a change waiting on this proof needs the record of its new name.
  const body = (await finishResponse.json().catch(() => null)) as { signInNames?: NameOffer } | null
  await addNameRecords(password, proof, body?.signInNames)
  return 'ok'
}
