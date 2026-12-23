import { apiFetch } from '@/lib/api'
import { authorizeAddress } from '@/lib/fresh-request'

export type PublicFederationProvider = {
  slug: string
  name: string
  kind: 'google' | 'microsoft' | 'okta' | 'oidc'
  loginUrl: string
}

function isSafeFederationLoginUrl(value: unknown): value is string {
  return typeof value === 'string' && /^\/auth\/federation\/(?:saml\/)?[A-Za-z0-9_-]{1,64}\/start$(?![\s\S])/.test(value)
}

function isPublicFederationProvider(value: unknown): value is PublicFederationProvider {
  if (!value || typeof value !== 'object') return false
  const { slug, name, kind, loginUrl } = value as Record<string, unknown>
  return typeof slug === 'string' && typeof name === 'string' && isSafeFederationLoginUrl(loginUrl)
    && (kind === 'google' || kind === 'microsoft' || kind === 'okta' || kind === 'oidc')
}

export type FederationRequester = <T>(path: string, init?: RequestInit) => Promise<T>

export async function fetchFederationProviders(
  signal?: AbortSignal,
  send: FederationRequester = apiFetch,
): Promise<PublicFederationProvider[]> {
  const body = await send<{ providers?: unknown } | null>('/api/federation/providers', { signal })
  return Array.isArray(body?.providers) ? body.providers.filter(isPublicFederationProvider) : []
}

export async function lookupFederationProvider(
  email: string,
  signal?: AbortSignal,
  send: FederationRequester = apiFetch,
): Promise<PublicFederationProvider | null> {
  if (!/^[^@\s]+@[^@\s]+$/.test(email)) return null
  const body = await send<{ provider?: unknown } | null>(`/api/federation/lookup?email=${encodeURIComponent(email)}`, { signal })
  return isPublicFederationProvider(body?.provider) ? body.provider : null
}

export type PublicSamlFederationProvider = {
  slug: string
  name: string
  kind: 'saml'
  loginUrl: string
}

function isPublicSamlProvider(value: unknown): value is PublicSamlFederationProvider {
  if (!value || typeof value !== 'object') return false
  const { slug, name, kind, loginUrl } = value as Record<string, unknown>
  return typeof slug === 'string' && typeof name === 'string' && kind === 'saml'
    && typeof loginUrl === 'string' && /^\/auth\/federation\/saml\/[A-Za-z0-9_-]{1,64}\/start$(?![\s\S])/.test(loginUrl)
}

export async function fetchSamlFederationProviders(signal?: AbortSignal, send: FederationRequester = apiFetch): Promise<PublicSamlFederationProvider[]> {
  const body = await send<{ providers?: unknown } | null>('/api/federation/saml/providers', { signal })
  return Array.isArray(body?.providers) ? body.providers.filter(isPublicSamlProvider) : []
}

export async function lookupSamlFederationProvider(email: string, signal?: AbortSignal, send: FederationRequester = apiFetch): Promise<PublicSamlFederationProvider | null> {
  if (!/^[^@\s]+@[^@\s]+$/.test(email)) return null
  const body = await send<{ provider?: unknown } | null>(`/api/federation/saml/lookup?email=${encodeURIComponent(email)}`, { signal })
  return isPublicSamlProvider(body?.provider) ? body.provider : null
}

export async function fetchSmartCardStatus(signal?: AbortSignal): Promise<boolean> {
  return (await apiFetch<{ enabled?: boolean }>('/api/x509/status', { signal })).enabled === true
}

export async function fetchPublicRegistrationStatus(signal?: AbortSignal): Promise<boolean> {
  return (await apiFetch<{ enabled?: boolean }>('/api/registration/config', { signal })).enabled === true
}

export function federationStartAddress(loginUrl: string, oq: string | undefined): string {
  if (!isSafeFederationLoginUrl(loginUrl)) throw new Error('Invalid federation login URL')
  const next = authorizeAddress(oq ?? '')
  return `${loginUrl}?redirect=${encodeURIComponent(next)}`
}

export type LoginRedirectError = 'oauth' | 'denied'

const LOGIN_ERROR_KEY = 'workpass:login-error'

export function stashLoginError(error: unknown, storage?: Pick<Storage, 'setItem'>): void {
  if (error !== 'denied' && error !== 'oauth') return
  try {
    const tab = storage ?? window.sessionStorage
    tab.setItem(LOGIN_ERROR_KEY, error)
  } catch {
    // Storage can be disabled by the browser.
  }
}

export function consumeStashedLoginError(storage?: Pick<Storage, 'getItem' | 'removeItem'>): LoginRedirectError | null {
  try {
    const tab = storage ?? window.sessionStorage
    const error = tab.getItem(LOGIN_ERROR_KEY)
    tab.removeItem(LOGIN_ERROR_KEY)
    return error === 'denied' || error === 'oauth' ? error : null
  } catch {
    return null
  }
}

export function loginRedirectErrorMessage(error: LoginRedirectError): string {
  return error === 'denied'
    ? '외부 계정으로 로그인할 수 없어요. 허용된 계정이 아니거나 추가 인증이 필요해요.'
    : '로그인 요청을 확인하지 못했어요. 다시 시도해 주세요.'
}
