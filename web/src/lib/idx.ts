import { apiFetch } from '@/lib/api'
import type { StepUpRequirement } from '@/lib/opaque'
import type { DeviceProof } from '@/lib/fingerprint'

/**
 * What the server says the sign-in screen is. The client renders this and owns
 * no sign-in copy of its own: titles, labels, fields, choices and alternative
 * actions all arrive in `remediation[0].ui`.
 */
export type IdxIcon = 'password' | 'passkey' | 'sms' | 'email'

export type IdxUiField = {
  name: string
  /** code: six digits; last4: the last four digits of a phone number. */
  kind: 'email' | 'identifier' | 'password' | 'code' | 'last4'
  label: string
  hint?: string
  autocomplete: string
  required: boolean
}

export type IdxUiOption = {
  id: string
  label: string
  description?: string
  icon: IdxIcon
}

export type IdxUiAlternative = {
  label: string
  icon?: IdxIcon
  action: 'passkey' | 'switch-method' | 'resend-code' | 'cancel' | 'skip-location' | 'request-link'
  placement: 'before' | 'after'
  variant: 'outline' | 'link'
}

export type IdxUiMessages = {
  invalid_credentials: string
  invalid_pair: string
  authenticator_invalid: string
  code_invalid: string
  code_sent_again: string
  passkey_failed: string
  rate_limited: string
  denied: string
  unavailable: string
  forbidden_app: string
  incomplete: string
  location_denied: string
  location_outside: string
  location_inaccurate: string
  location_blocked: string
  link_sent: string
  link_unavailable: string
}

export type IdxUi = {
  title: string
  description?: string
  badge?: IdxIcon
  fields: IdxUiField[]
  options: IdxUiOption[]
  submit?: { label: string }
  action: 'identify' | 'select-authenticator' | 'send-code' | 'verify-code' | 'authenticator-code' | 'opaque-password' | 'passkey' | 'share-location'
  alternatives: IdxUiAlternative[]
  separator?: string
  messages: IdxUiMessages
}

type IdxRemediation = {
  name: string
  href?: string
  ui?: IdxUi
}

type IdxEnvelope = {
  stateHandle: string
  remediation?: { value?: IdxRemediation[] }
  user?: { value?: { identifier?: string } }
  app?: { value?: { label?: string } }
}

export type IdxState = {
  stateHandle: string
  /** Remediation name from the server (identify, challenge-authenticator, ...). */
  step: string
  ui: IdxUi
  appLabel: string
  identifier: string | null
}

function toState(body: IdxEnvelope): IdxState {
  const remediation = body?.remediation?.value?.[0]
  if (!remediation?.ui) throw new Error('The server sent no screen definition')
  return {
    stateHandle: body.stateHandle,
    step: remediation.name,
    ui: remediation.ui,
    appLabel: body.app?.value?.label ?? 'WorkPass',
    identifier: body.user?.value?.identifier ?? null,
  }
}

function post(path: string, body: unknown, signal?: AbortSignal): Promise<IdxEnvelope> {
  return apiFetch<IdxEnvelope>(path, { method: 'POST', body: JSON.stringify(body), signal })
}

/** Begin (or restart) a transaction for a signed authorization request. */
export async function idxIntrospect(
  oauthQuery?: string,
  options: { skipLocation?: boolean; signal?: AbortSignal } = {},
): Promise<IdxState> {
  const body = { ...(oauthQuery ? { oauthQuery } : {}), ...(options.skipLocation ? { skipLocation: true } : {}) }
  return toState(await post('/idp/idx/introspect', body, options.signal))
}

/** Ask for a set-password link. The answer is the same for every address, so nothing is learned from it. */
export async function idxRequestLink(handle: string, signal?: AbortSignal): Promise<void> {
  await post('/idp/idx/request-link', { stateHandle: handle }, signal)
}

/** Submit the email. Unknown addresses get a plausible answer, never an error. A 401 is an expired handle. */
export async function idxIdentify(handle: string, identifier: string, signal?: AbortSignal): Promise<IdxState> {
  return toState(await post('/idp/idx/identify', { identifier, stateHandle: handle }, signal))
}

export const PASSWORD_STEP = 'autPasswordWorkPass0001'
/** The one-time code step that follows a password when the server wants more than that. */
export const AFTER_PASSWORD_STEP = 'autPasswordAppWorkPass0005'

/**
 * Ask for a sign-in code, or for the last one again when nothing is named. By email it is answered the same for
 * every address; by text only the right last four digits go on, and the third miss starts over.
 */
export async function idxSendCode(handle: string, to: { channel: IdxIcon; last4?: string } | null, signal?: AbortSignal): Promise<IdxState> {
  return toState(await post('/idp/idx/code/send', { stateHandle: handle, ...to }, signal))
}

/** Trade the code for a session (an HttpOnly cookie), and learn whether a second factor is still owed. */
export async function idxVerifyCode(
  handle: string,
  code: string,
  { fingerprint, rememberMe, signal }: { fingerprint?: DeviceProof | null; rememberMe?: boolean; signal?: AbortSignal },
): Promise<StepUpRequirement | null> {
  const body = await apiFetch<{ stepUpChallenge?: StepUpRequirement } | null>('/idp/idx/code/verify', {
    method: 'POST',
    signal,
    body: JSON.stringify({
      stateHandle: handle,
      code,
      ...(fingerprint ? { fingerprint } : {}),
      ...(rememberMe === undefined ? {} : { rememberMe }),
    }),
  })
  return body?.stepUpChallenge?.required ? body.stepUpChallenge : null
}

/** Pick an authenticator, or omit the id to be shown the choice again. */
export async function idxChallenge(handle: string, authenticatorId?: string, signal?: AbortSignal): Promise<IdxState> {
  const body = { stateHandle: handle, ...(authenticatorId ? { authenticator: { id: authenticatorId } } : {}) }
  return toState(await post('/idp/idx/challenge', body, signal))
}
