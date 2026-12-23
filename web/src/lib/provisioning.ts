export type ProvisioningView = {
  configured: boolean
  enabled: boolean
  baseUrl: string | null
  baseUrlHost: string | null
  tokenSet: boolean
  authMode: 'bearer' | 'oauth2'
  oauthTokenUrl: string | null
  oauthClientId: string | null
  oauthSecretSet: boolean
  oauthScope: string | null
  lastTestAt: string | null
  lastTestOk: boolean | null
  counts: { pending: number; in_progress: number; succeeded: number; failed: number; outcome_unknown: number }
  lastSyncAt: string | null
  syncRunning: boolean
  canStoreSecrets: boolean
  syncGroups: boolean
  groupCount: number
}

export type ProvisioningDraft = {
  baseUrl: string
  authMode: 'bearer' | 'oauth2'
  bearerToken: string
  oauthTokenUrl: string
  oauthClientId: string
  clientSecret: string
  oauthScope: string
  enabled: boolean
  syncGroups: boolean
}

export class ProvisioningError extends Error {}

export function provisioningDraft(view: ProvisioningView): ProvisioningDraft {
  return {
    baseUrl: view.baseUrl ?? '',
    authMode: view.authMode ?? 'bearer',
    bearerToken: '',
    oauthTokenUrl: view.oauthTokenUrl ?? '',
    oauthClientId: view.oauthClientId ?? '',
    clientSecret: '',
    oauthScope: view.oauthScope ?? '',
    enabled: view.enabled,
    syncGroups: view.syncGroups,
  }
}

function originOf(address: string | null): string | null {
  try {
    return address ? new URL(address.trim()).origin : null
  } catch {
    return null
  }
}

const moved = (stored: string | null, next: string) => stored !== null && originOf(next) !== null && originOf(next) !== originOf(stored)

/**
 * Why the secret has to be typed: none is stored for this way of signing in, or the address moved to
 * another server, which must not be handed the old one. Null when the stored secret can stay.
 */
export function secretNeeded(view: ProvisioningView, draft: ProvisioningDraft): 'missing' | 'moved' | null {
  const stored = view.authMode === draft.authMode && (draft.authMode === 'bearer' ? view.tokenSet : view.oauthSecretSet)
  if (!stored) return 'missing'
  return moved(view.baseUrl, draft.baseUrl) || (draft.authMode === 'oauth2' && moved(view.oauthTokenUrl, draft.oauthTokenUrl)) ? 'moved' : null
}

/** The save body; a secret that was not typed is left out. Throws what the administrator has to fix. */
export function provisioningBody(view: ProvisioningView, draft: ProvisioningDraft) {
  if (!originOf(draft.baseUrl)) throw new ProvisioningError('SCIM 서버 주소를 https://부터 입력해 주세요.')
  const bearer = draft.authMode === 'bearer'
  if (!bearer && !originOf(draft.oauthTokenUrl)) throw new ProvisioningError('토큰 발급 주소를 https://부터 입력해 주세요.')
  if (!bearer && !draft.oauthClientId.trim()) throw new ProvisioningError('클라이언트 ID를 입력해 주세요.')
  const secret = bearer ? draft.bearerToken.trim() : draft.clientSecret
  const needed = secretNeeded(view, draft)
  if (needed && !secret) {
    const what = bearer ? 'Bearer 토큰을' : '클라이언트 비밀키를'
    throw new ProvisioningError(needed === 'moved' ? `주소의 서버가 바뀌어서 ${what} 다시 입력해야 해요.` : `${what} 입력해 주세요.`)
  }
  return {
    baseUrl: draft.baseUrl.trim(),
    authMode: draft.authMode,
    ...(bearer
      ? secret
        ? { bearerToken: secret }
        : {}
      : {
          oauthTokenUrl: draft.oauthTokenUrl.trim(),
          oauthClientId: draft.oauthClientId.trim(),
          oauthScope: draft.oauthScope.trim(),
          ...(secret ? { clientSecret: secret } : {}),
        }),
    enabled: draft.enabled,
    syncGroups: draft.syncGroups,
  }
}
