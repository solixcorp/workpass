import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

/** How an app signs users in. `api` is an OAuth client with no user (machine to machine). */
export type ApprovalMethod = 'device_code' | 'ciba'
export type Method = 'oidc' | 'saml' | 'wsfed' | 'swa' | 'api' | 'bookmark' | ApprovalMethod
export type ClientType = 'web' | 'spa' | 'native' | 'service'
export type GrantKey = 'authorization_code' | 'refresh_token' | 'client_credentials' | 'device_code' | 'ciba'

/**
 * What the sign-in gate of an app reads its access rules by; null for a bookmark. The portal reads `app:<slug>` instead,
 * so a rule has to be stored under both.
 */
export function gateSubject(protocol: string, binding: string | null | undefined): string | null {
  return binding && protocol !== 'bookmark' ? `${protocol}:${binding}` : null
}

/** The server keeps rules (groups included) only for identifiers of these characters (src/access/policies.ts). */
export const canHoldRules = (subject: string | null) => subject === null || /^[a-z]+:[A-Za-z0-9_.:/-]{1,2000}$/.test(subject)

/** A value the server would refuse: which field of the form, which row of a list, and what to do about it. */
export type FieldProblem = { field: string; message: string; index?: number }

/** The ways to connect an app, the common ones first: what it is for, then the name of the protocol. */
export const METHODS: Array<{ value: Method; title: string; protocol: string; description: string; common: boolean }> = [
  { value: 'oidc', title: '직접 만든 앱 연결', protocol: 'OIDC', description: '개발 중인 앱이나 OpenID Connect를 지원하는 서비스에 써요.', common: true },
  { value: 'saml', title: 'SAML을 쓰는 서비스 연결', protocol: 'SAML 2.0', description: '업무용 서비스의 SSO 설정에서 SAML을 요구할 때 써요.', common: true },
  { value: 'bookmark', title: '링크만 추가', protocol: '북마크', description: '로그인 연동 없이 포털에 바로 가기를 만들어요.', common: true },
  { value: 'swa', title: '비밀번호를 대신 채우기', protocol: 'SWA', description: 'SSO를 지원하지 않는 사이트의 로그인 칸을 채워 줘요.', common: false },
  { value: 'api', title: '서버끼리 API 호출', protocol: 'OAuth 2.0', description: '사용자 없이 프로그램이 자기 이름으로 토큰을 받아요.', common: false },
  { value: 'wsfed', title: '오래된 Microsoft 서비스 연결', protocol: 'WS-Federation', description: 'SharePoint 서버처럼 WS-Fed만 쓰는 서비스에 써요.', common: false },
  { value: 'device_code', title: '기기 코드 로그인', protocol: 'RFC 8628', description: '터미널 프로그램, TV처럼 로그인 화면을 띄우기 어려운 앱이에요. 앱에 나온 코드를 휴대폰이나 컴퓨터에서 확인하고 승인해요.', common: false },
  { value: 'ciba', title: '휴대폰 승인 로그인', protocol: 'CIBA', description: '콜센터나 매장 단말기에서 써요. 직원이 등록한 휴대폰에서 앱 화면과 같은 숫자를 눌러 승인해요.', common: false },
]

export const isApprovalMethod = (method: unknown): method is ApprovalMethod => method === 'device_code' || method === 'ciba'

export const protocolForMethod = (method: Method) => method === 'api' || isApprovalMethod(method) ? 'oidc' : method

export function approvalEndpoint(method: ApprovalMethod, discovery?: Discovery): string | undefined {
  return method === 'device_code' ? discovery?.device_authorization_endpoint : discovery?.backchannel_authentication_endpoint
}

export function approvalMethodStatus(method: ApprovalMethod, discovery: Discovery | undefined, failed = false) {
  if (failed) return '서버에서 이 방법을 쓸 수 있는지 확인하지 못했어요. 잠시 뒤 다시 시도하세요.'
  if (!discovery) return '서버에서 이 방법을 쓸 수 있는지 확인 중이에요.'
  return approvalEndpoint(method, discovery) ? null : '이 서버에서 이 로그인 방법이 꺼져 있어요.'
}

export const CLIENT_TYPES: Array<{ value: Exclude<ClientType, 'service'>; label: string; description: string }> = [
  { value: 'web', label: '웹 애플리케이션', description: '서버가 비밀키를 보관해요. 예: Java, Node.js, PHP' },
  { value: 'spa', label: '싱글 페이지 애플리케이션', description: '서버 없이 브라우저에서만 돌아요. 예: React, Vue' },
  { value: 'native', label: '네이티브 애플리케이션', description: '휴대폰이나 컴퓨터에 설치해요. 예: iOS, Android' },
]

/**
 * What can be set up for an app after it is made, by how it signs people in. The server sends entitlements over these
 * protocols only (src/entitlements/store.ts) and tells an app about a sign-out over OIDC and SAML only. An API service
 * has no people.
 */
export function appCapabilities(protocol: string, clientType?: ClientType) {
  const people = clientType !== 'service'
  return {
    assignment: people,
    entitlements: people && ['oidc', 'saml', 'wsfed'].includes(protocol),
    provisioning: people,
    logout: people && ['oidc', 'saml'].includes(protocol),
  }
}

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
  ciba: { label: 'CIBA', description: '사용자가 등록한 승인 기기에서 앱 화면과 같은 숫자를 눌러 승인해요.' },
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
  tokenEndpointAuthMethod?: string | null
  resources?: string[]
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

export class SamlDraftError extends Error {
  readonly field: string | null
  constructor(message: string, field: string | null = null) {
    super(message)
    this.field = field
  }
}

function validateSamlUrl(url: string, label: string, field: string) {
  const authority = /^https:\/\/([^/?#]+)/.exec(url)?.[1]
  if (!authority || /[\s\\]/.test(url) || !URL.canParse(url)) {
    throw new SamlDraftError(`${label}에 https://로 시작하는 올바른 주소를 입력해 주세요.`, field)
  }
  if (authority.includes('@')) throw new SamlDraftError(`${label}에 사용자 이름이나 비밀번호를 넣을 수 없어요.`, field)
  if (url.includes('#')) throw new SamlDraftError(`${label}에서 #과 그 뒤의 내용을 지워 주세요.`, field)
}

export function normalizeSamlUrls(primaryAcsUrl: string, extraAcsUrlsText: string, sloUrlText: string) {
  const acsUrl = primaryAcsUrl.trim()
  validateSamlUrl(acsUrl, '기본 ACS 주소', 'acsUrl')
  const extra = extraAcsUrlsText.split(/[\r\n,]/).map((url) => url.trim()).filter(Boolean)
  const acsUrls = [...new Set([acsUrl, ...extra])]
  if (acsUrls.length > 10) throw new SamlDraftError('기본 주소를 포함해 ACS 주소를 최대 10개까지 등록할 수 있어요.', 'extraAcsUrls')
  for (const url of acsUrls.slice(1)) validateSamlUrl(url, '추가 ACS 주소', 'extraAcsUrls')
  const sloUrl = sloUrlText.trim() || null
  if (sloUrl) validateSamlUrl(sloUrl, '로그아웃 주소', 'sloUrl')
  return { acsUrl, acsUrls, sloUrl }
}

const NEEDS_SIGNING = '로그인 요청 서명을 확인하려면 서명 인증서(PEM)를 입력해 주세요.'
const NEEDS_ENCRYPTION = '로그인 응답을 암호화하려면 앱의 암호화 인증서(PEM)를 입력해 주세요.'

/** Shared by create and edit. Only creation can set the provider's entity ID. */
export function normalizeSamlDraft(draft: SamlDraft) {
  const urls = normalizeSamlUrls(draft.acsUrl, draft.extraAcsUrls, draft.sloUrl)
  const signingCertificate = draft.certificate.trim()
  if (draft.wantAuthnRequestsSigned && !signingCertificate) {
    throw new SamlDraftError(NEEDS_SIGNING, 'signingCertificate')
  }
  const encryptionCertificate = draft.encryptionCertificate?.trim() ?? ''
  if (draft.encryptAssertions && !encryptionCertificate) {
    throw new SamlDraftError(NEEDS_ENCRYPTION, 'encryptionCertificate')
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

const PEM_CERTIFICATE = /^-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----$/

/** Everything to fix in a registration, new or existing, in the order the form shows it. */
export function samlProblems(draft: SamlDraft): FieldProblem[] {
  const problems: FieldProblem[] = []
  const attempt = (check: () => unknown) => {
    try {
      check()
      return true
    } catch (error) {
      if (!(error instanceof SamlDraftError)) throw error
      problems.push({ field: error.field ?? 'acsUrl', message: error.message })
      return false
    }
  }
  const certificate = (field: string, text: string, needed: string | null) => {
    if (needed && !text) problems.push({ field, message: needed })
    else if (text && !PEM_CERTIFICATE.test(text)) problems.push({ field, message: '인증서 하나를 -----BEGIN CERTIFICATE----- 줄부터 끝 줄까지 그대로 붙여 넣으세요.' })
  }
  const entityId = draft.entityId.trim()
  if (!entityId) problems.push({ field: 'entityId', message: '앱이 알려 준 엔티티 ID를 넣으세요.' })
  else if (entityId.length > 2000 || /[\t\r\n"']/.test(entityId)) problems.push({ field: 'entityId', message: '엔티티 ID에 따옴표나 줄바꿈을 넣을 수 없어요. 앱이 알려 준 값을 그대로 넣으세요.' })
  const primary = attempt(() => normalizeSamlUrls(draft.acsUrl, '', '')) ? draft.acsUrl : 'https://placeholder.invalid'
  certificate('signingCertificate', draft.certificate.trim(), draft.wantAuthnRequestsSigned ? NEEDS_SIGNING : null)
  attempt(() => normalizeSamlUrls(primary, draft.extraAcsUrls, ''))
  attempt(() => normalizeSamlUrls(primary, '', draft.sloUrl))
  certificate('encryptionCertificate', draft.encryptionCertificate?.trim() ?? '', draft.encryptAssertions ? NEEDS_ENCRYPTION : null)
  return problems
}

/** The server's refusal of a registration, at the field it is about. */
export function samlServerProblem(message: string): FieldProblem | null {
  const encryption = samlEncryptionMessage(message)
  if (encryption) return { field: 'encryptionCertificate', message: encryption }
  return /서명 인증서를 쓸 수 없습니다/.test(message) ? { field: 'signingCertificate', message: '이 인증서를 쓸 수 없어요. 유효 기간이 남은 2048비트 이상의 RSA 인증서(PEM)인지 확인하세요.' } : null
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
  // The server hands out at most 100 at a time, by id.
  queryFn: async () => {
    const groups: DirectoryGroup[] = []
    let cursor: string | null = null
    do {
      const page: { groups: DirectoryGroup[]; nextCursor?: string | null } = await apiFetch(`/api/admin/directory-groups?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`)
      groups.push(...page.groups)
      cursor = page.nextCursor ?? null
    } while (cursor)
    return groups.sort((a, b) => a.name.localeCompare(b.name, 'ko'))
  },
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
