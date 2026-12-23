import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

/** How an app signs users in. `api` is an OAuth client with no user (machine to machine). */
export type Method = 'oidc' | 'saml' | 'wsfed' | 'swa' | 'api' | 'bookmark'
export type ClientType = 'web' | 'spa' | 'native' | 'service'
export type GrantKey = 'authorization_code' | 'refresh_token' | 'client_credentials' | 'device_code' | 'ciba'

export const METHODS: Array<{ value: Method; label: string; description: string }> = [
  {
    value: 'oidc',
    label: 'OIDC - OpenID Connect',
    description: 'OAuth 2.0 기반 토큰 로그인이에요. 직접 만드는 앱이나 새로 연동하는 앱에 권장해요.',
  },
  {
    value: 'saml',
    label: 'SAML 2.0',
    description: 'XML 기반 표준 로그인이에요. 연동할 서비스가 SAML만 지원할 때 써요.',
  },
  {
    value: 'wsfed',
    label: 'WS-Federation',
    description: 'Microsoft 계열 서비스가 쓰는 수동형 로그인이에요.',
  },
  {
    value: 'swa',
    label: 'SWA - 보안 웹 인증',
    description: '로그인 화면에 계정을 대신 채워 넣는 방식이에요. OIDC나 SAML을 지원하지 않을 때 써요.',
  },
  {
    value: 'api',
    label: 'API 서비스',
    description: '사용자 없이 서버끼리 범위가 정해진 OAuth 2.0 토큰으로 API를 호출해요.',
  },
  {
    value: 'bookmark',
    label: '북마크',
    description: '로그인 연동 없이 포털에 링크만 보여 줘요.',
  },
]

export const CLIENT_TYPES: Array<{ value: Exclude<ClientType, 'service'>; label: string; description: string }> = [
  {
    value: 'web',
    label: '웹 애플리케이션',
    description: '서버에서 인증과 토큰을 처리하는 앱이에요. (예: Go, Java, ASP.NET, Node.js, PHP)',
  },
  {
    value: 'spa',
    label: '싱글 페이지 애플리케이션',
    description: '브라우저에서 실행되고 클라이언트가 토큰을 받는 앱이에요. (예: JavaScript, Angular, React, Vue)',
  },
  {
    value: 'native',
    label: '네이티브 애플리케이션',
    description: '기기에서 직접 실행되고 HTTP가 아닌 콜백으로 돌아오는 앱이에요. (예: iOS, Android, React Native)',
  },
]

export const PROTOCOL_LABELS: Record<string, string> = {
  bookmark: '북마크',
  oidc: 'OIDC',
  saml: 'SAML',
  wsfed: 'WS-Fed',
  swa: 'SWA',
}

export const CLIENT_TYPE_LABELS: Record<ClientType, string> = {
  web: '웹 애플리케이션',
  spa: '싱글 페이지 애플리케이션',
  native: '네이티브 애플리케이션',
  service: 'API 서비스',
}

export const GRANT_LABELS: Record<GrantKey, { label: string; description: string }> = {
  authorization_code: { label: '인증 코드', description: '사용자가 로그인하고 코드를 받아 토큰으로 바꿔요.' },
  refresh_token: { label: '리프레시 토큰', description: '다시 로그인하지 않고 토큰을 갱신해요.' },
  client_credentials: { label: '클라이언트 자격 증명', description: '앱이 자기 자신의 이름으로 토큰을 받아요.' },
  device_code: { label: '기기 코드', description: '화면이 작거나 입력이 불편한 기기에서 다른 기기로 승인해요.' },
  ciba: { label: 'CIBA', description: '앱이 요청하면 사용자가 자기 기기에서 승인해요.' },
}

export type OidcClient = {
  clientId: string
  name: string
  applicationType: ClientType
  confidential: boolean
  grants: GrantKey[]
  redirectUris: string[]
  postLogoutRedirectUris: string[]
  scopes: string[]
  requirePkce: boolean
  dpop: boolean
  disabled: boolean
  backchannelLogoutUri?: string | null
  backchannelLogoutSessionRequired?: boolean
}

export const SAML_NAME_ID_FORMATS = ['emailAddress', 'persistent', 'transient', 'unspecified'] as const
export type SamlNameIdFormat = (typeof SAML_NAME_ID_FORMATS)[number]
export const SAML_NAME_ID_LABELS: Record<SamlNameIdFormat, string> = {
  emailAddress: '이메일 주소',
  persistent: '고유 식별자 (Persistent)',
  transient: '일회성 식별자 (Transient)',
  unspecified: '형식 지정 안 함',
}

export type SamlProvider = {
  entityId: string
  acsUrl: string
  acsUrls?: string[]
  sloUrl?: string | null
  nameIdFormat?: SamlNameIdFormat
  wantAuthnRequestsSigned?: boolean
  signingCertificate: string
  /** Missing when the server's database has no place for it yet. */
  encryptAssertions?: boolean
  encryptionCertificate?: string
}

export type Integration = {
  protocol: string
  binding: string | null
  issuer: string
  oidc?: OidcClient | null
  saml?: SamlProvider | null
  wsfed?: { realm: string; replyUrl: string } | null
  swa?: { name: string; origin: string } | null
  endpoints?: Record<string, string>
}

export function samlDraftFromProvider(provider?: SamlProvider) {
  return {
    entityId: provider?.entityId ?? '',
    acsUrl: provider?.acsUrl ?? '',
    extraAcsUrls: provider?.acsUrls?.filter((url) => url !== provider.acsUrl).join('\n') ?? '',
    sloUrl: provider?.sloUrl ?? '',
    nameIdFormat: provider?.nameIdFormat ?? 'emailAddress',
    wantAuthnRequestsSigned: provider?.wantAuthnRequestsSigned !== false,
    certificate: provider?.signingCertificate ?? '',
    encryptAssertions: provider?.encryptAssertions,
    encryptionCertificate: provider?.encryptionCertificate,
  }
}

export type SamlDraft = ReturnType<typeof samlDraftFromProvider>

/** The draft after an import: what the metadata says, and the encryption settings already made where it says nothing. */
export function samlDraftFromMetadata(provider: SamlProvider, draft: SamlDraft): SamlDraft {
  return {
    ...samlDraftFromProvider(provider),
    encryptAssertions: draft.encryptAssertions,
    encryptionCertificate: provider.encryptionCertificate || draft.encryptionCertificate,
  }
}

export class SamlDraftError extends Error {}

function validateSamlUrl(url: string, label: string) {
  const authority = /^https:\/\/([^/?#]+)/.exec(url)?.[1]
  if (!authority || /[\s\\]/.test(url) || !URL.canParse(url)) {
    throw new SamlDraftError(`${label}에 https://로 시작하는 올바른 주소를 입력해 주세요.`)
  }
  if (authority.includes('@')) throw new SamlDraftError(`${label}에 사용자 이름이나 비밀번호를 넣을 수 없어요.`)
  if (url.includes('#')) throw new SamlDraftError(`${label}에서 #과 그 뒤의 내용을 지워 주세요.`)
}

export function normalizeSamlUrls(primaryAcsUrl: string, extraAcsUrlsText: string, sloUrlText: string) {
  const acsUrl = primaryAcsUrl.trim()
  validateSamlUrl(acsUrl, '기본 ACS 주소')
  const extra = extraAcsUrlsText.split(/[\r\n,]/).map((url) => url.trim()).filter(Boolean)
  const acsUrls = [...new Set([acsUrl, ...extra])]
  if (acsUrls.length > 10) throw new SamlDraftError('기본 주소를 포함해 ACS 주소를 최대 10개까지 등록할 수 있어요.')
  for (const url of acsUrls.slice(1)) validateSamlUrl(url, '추가 ACS 주소')
  const sloUrl = sloUrlText.trim() || null
  if (sloUrl) validateSamlUrl(sloUrl, '로그아웃 주소')
  return { acsUrl, acsUrls, sloUrl }
}

/** Shared by create and edit. Only creation can set the provider's entity ID. */
export function normalizeSamlDraft(draft: SamlDraft) {
  const urls = normalizeSamlUrls(draft.acsUrl, draft.extraAcsUrls, draft.sloUrl)
  const signingCertificate = draft.certificate.trim()
  if (draft.wantAuthnRequestsSigned && !signingCertificate) {
    throw new SamlDraftError('로그인 요청 서명을 확인하려면 서명 인증서(PEM)를 입력해 주세요.')
  }
  const encryptionCertificate = draft.encryptionCertificate?.trim() ?? ''
  if (draft.encryptAssertions && !encryptionCertificate) {
    throw new SamlDraftError('로그인 응답을 암호화하려면 앱의 암호화 인증서(PEM)를 입력해 주세요.')
  }
  const encryption = draft.encryptAssertions !== undefined || draft.encryptionCertificate !== undefined
  return {
    ...urls,
    nameIdFormat: draft.nameIdFormat,
    wantAuthnRequestsSigned: draft.wantAuthnRequestsSigned,
    signingCertificate,
    // Left out when nobody set them, so a server without encryption still takes the rest.
    ...(encryption ? { encryptAssertions: draft.encryptAssertions === true, encryptionCertificate } : {}),
  }
}

/** The server's English answers about assertion encryption, in the administrator's words. */
export function samlEncryptionMessage(serverMessage: string): string | null {
  if (serverMessage === 'Invalid SAML assertion encryption settings') return '암호화 인증서를 쓸 수 없어요. 유효 기간이 남은 2048비트 이상의 RSA 인증서(PEM)인지 확인해 주세요.'
  if (serverMessage === 'SAML assertion encryption is unavailable') return '이 서버의 데이터베이스가 아직 응답 암호화를 지원하지 않아요. 서버를 업데이트한 뒤 다시 켜 주세요.'
  if (serverMessage === 'SAML assertion encryption settings changed concurrently') return '그사이 다른 관리자가 암호화 설정을 바꿨어요. 창을 닫고 바뀐 내용을 확인한 뒤 다시 시도해 주세요.'
  return null
}

export type Assignment = { mode: 'everyone' | 'groups'; groups: Array<{ id: string; name: string }> }

export type DirectoryGroup = { id: string; name: string }

export const groupsQuery = queryOptions({
  queryKey: ['admin', 'groups', 'all'],
  queryFn: async () => (await apiFetch<{ groups: DirectoryGroup[] }>('/api/admin/directory-groups?limit=100')).groups,
})

export const integrationKey = (slug: string) => ['admin', 'application', slug, 'integration'] as const
export const assignmentKey = (slug: string) => ['admin', 'application', slug, 'assignment'] as const

export function integrationQuery(slug: string) {
  return queryOptions({
    queryKey: integrationKey(slug),
    queryFn: () => apiFetch<Integration>(`/api/admin/applications/${slug}/integration`),
  })
}

export function assignmentQuery(slug: string) {
  return queryOptions({
    queryKey: assignmentKey(slug),
    queryFn: () => apiFetch<Assignment>(`/api/admin/applications/${slug}/assignment`),
  })
}

export type SamlAttributeMapping = { source: string; name: string }

export type SamlAttributes = {
  sources: string[]
  mappings: SamlAttributeMapping[]
  sharedWith: Array<{ slug: string; name: string }>
}

const isText = (value: unknown): value is string => typeof value === 'string'

/** Reads the saml-attributes body; a missing `sharedWith` is an empty list, any other mismatch throws. */
export function parseSamlAttributes(value: unknown): SamlAttributes {
  const body = value as { sources?: unknown; mappings?: unknown; sharedWith?: unknown } | null
  const sources = body?.sources
  const mappings = body?.mappings
  const sharedWith = body?.sharedWith ?? []
  if (!Array.isArray(sources) || !sources.every(isText)) throw new Error('saml-attributes')
  if (!Array.isArray(mappings) || !mappings.every((m) => m && isText(m.source) && isText(m.name))) throw new Error('saml-attributes')
  if (!Array.isArray(sharedWith) || !sharedWith.every((app) => app && isText(app.slug) && isText(app.name))) throw new Error('saml-attributes')
  return {
    sources,
    mappings: mappings.map(({ source, name }) => ({ source, name })),
    sharedWith: sharedWith.map(({ slug, name }) => ({ slug, name })),
  }
}

export const samlAttributesKey = (slug: string) => ['admin', 'application', slug, 'saml-attributes'] as const

export function samlAttributesQuery(slug: string) {
  return queryOptions({
    queryKey: samlAttributesKey(slug),
    queryFn: async () => parseSamlAttributes(await apiFetch<unknown>(`/api/admin/applications/${slug}/saml-attributes`)),
  })
}

export type Discovery = Record<string, string>

export const discoveryQuery = queryOptions({
  queryKey: ['oidc-discovery'],
  queryFn: async () => {
    const response = await fetch('/.well-known/openid-configuration', { headers: { Accept: 'application/json' } })
    if (!response.ok) throw new Error('discovery')
    return (await response.json()) as Discovery
  },
  staleTime: 5 * 60_000,
})

/** An identifier like `my-web-app` from a display name; empty when nothing usable is left. */
export function slugify(name: string): string {
  return name
    .normalize('NFKD')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)
}

export function parseMethod(value: unknown): Method | null {
  return METHODS.some((method) => method.value === value) ? (value as Method) : null
}

export function parseClientType(value: unknown): Exclude<ClientType, 'service'> {
  return value === 'spa' || value === 'native' ? value : 'web'
}
