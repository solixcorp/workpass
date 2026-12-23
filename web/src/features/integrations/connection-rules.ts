/**
 * What the connection forms (external sign-in, token servers, directory, hooks, server access) check
 * before sending and what exactly they send. The limits are the server's own; it still decides.
 */
import { outboundHostProblem } from '../../../../src/delivery/outbound'

export type Failure = { message: string; field?: string }
export type Draft<Body> = { ok: true; body: Body } | { ok: false; failure: Failure }

const reject = (message: string, field?: string): { ok: false; failure: Failure } => ({ ok: false, failure: { message, field } })

const DELETE_WHILE_ON = '먼저 꺼야 삭제할 수 있어요.'
export const NEW_SECRET_NEEDED = '주소의 서버가 바뀌었어요. 새 서버에서 쓸 비밀키를 다시 입력해 주세요.'

/** The server's English answers in our words: a table, or a function where the answer carries a number. */
export type KnownAnswers = Record<string, string> | ((message: string) => string | undefined)

/**
 * The sentence shown for a refused request: the server's own when it is Korean, a known English answer
 * in our words, else the fallback.
 */
export function errorText(error: unknown, fallback: string, known: KnownAnswers = {}): string {
  if (!(error instanceof Error)) return fallback
  if (error.name === 'NetworkError') return '서버에 연결하지 못했어요. 인터넷 연결을 확인하고 다시 시도해 주세요.'
  if (/^disable\b/i.test(error.message) || error.message.startsWith('비활성화한 뒤 삭제')) return DELETE_WHILE_ON
  const ours = typeof known === 'function' ? known(error.message) : known[error.message]
  if (ours) return ours
  if (/[가-힣]/.test(error.message)) return error.message
  const status = (error as { status?: unknown }).status
  if (status === 404) return '이미 삭제된 항목이에요. 목록을 다시 확인해 주세요.'
  if (status === 429) return '요청이 많아 잠시 멈췄어요. 조금 뒤에 다시 시도해 주세요.'
  return fallback
}

export const splitWords = (text: string) => [...new Set(text.split(/[\s,]+/).filter(Boolean))]
export const splitLines = (text: string) => [...new Set(text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean))]

/** 900 → "15분", 5400 → "1시간 30분", 45 → "45초" */
export function durationText(seconds: number): string {
  const parts = [
    [Math.floor(seconds / 3600), '시간'],
    [Math.floor((seconds % 3600) / 60), '분'],
    [seconds % 60, '초'],
  ] as const
  return parts.flatMap(([count, unit]) => (count ? [`${count}${unit}`] : [])).join(' ') || '0초'
}

const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/
const SLUG_HELP = '영문 소문자, 숫자, 하이픈만 쓸 수 있고 하이픈으로 시작하거나 끝날 수 없어요.'

function slugProblem(slug: string, taken: readonly string[] = []): string | null {
  if (!slug) return '식별자를 입력해 주세요.'
  if (!SLUG.test(slug)) return SLUG_HELP
  if (taken.includes(slug)) return '이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.'
  return null
}

/** Why the server would not call this address, or null. The same host rule the server applies. */
export function httpsProblem(raw: string, { query = true }: { query?: boolean } = {}): string | null {
  const text = raw.trim()
  if (!text) return '주소를 입력해 주세요.'
  let url: URL
  try {
    url = new URL(text)
  } catch {
    return 'https://로 시작하는 전체 주소를 입력해 주세요.'
  }
  if (url.protocol !== 'https:') return 'https://로 시작하는 주소만 쓸 수 있어요.'
  if (text.length > 2048) return '주소가 너무 길어요. 2,048자까지 쓸 수 있어요.'
  if (url.username || url.password) return '주소에 사용자 이름이나 비밀번호를 넣을 수 없어요.'
  if (url.hash) return '주소에서 #과 그 뒤의 내용을 지워 주세요.'
  if (!query && url.search) return '주소에서 ?와 그 뒤의 내용을 지워 주세요.'
  if (outboundHostProblem(url.hostname)) return '사내 주소는 쓸 수 없어요. 인터넷에서 접속할 수 있는 주소를 입력해 주세요.'
  return null
}

/** A stored secret belongs to the server it was given for: another origin needs its own. */
export function originChanged(before: string, after: string): boolean {
  try {
    return new URL(before.trim()).origin !== new URL(after.trim()).origin
  } catch {
    return true
  }
}

/** Undefined (left out of the request) keeps what is stored. */
const secretOrKeep = (secret: string) => (secret.trim() ? secret : undefined)

export function parseDomains(text: string, { max = 50, dotted = true }: { max?: number; dotted?: boolean } = {}): { domains: string[] } | { problem: string } {
  const domains = splitWords(text.toLowerCase())
  if (domains.length > max) return { problem: `이메일 도메인은 ${max}개까지 넣을 수 있어요.` }
  for (const domain of domains) {
    const labels = domain.split('.')
    if (domain.length > 253 || (dotted && labels.length < 2) || labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      return { problem: `‘${domain}’은(는) 이메일 도메인이 아니에요. example.com처럼 입력해 주세요.` }
    }
  }
  return { domains }
}

function certificateProblem(pem: string): string | null {
  if (!pem.trim()) return '인증서를 붙여 넣어 주세요.'
  if (/PRIVATE KEY/.test(pem)) return '개인 키가 들어 있어요. 인증서(CERTIFICATE) 부분만 붙여 넣어 주세요.'
  if (!/-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(pem)) return '-----BEGIN CERTIFICATE-----로 시작하는 PEM 형식이어야 해요.'
  if ((pem.match(/-----BEGIN CERTIFICATE-----/g) ?? []).length > 1) return '인증서를 하나만 붙여 넣어 주세요.'
  return null
}

function wholeNumber(text: string, min: number, max: number): number | null {
  const value = Number(text)
  return text.trim() && Number.isInteger(value) && value >= min && value <= max ? value : null
}

// ─── External sign-in: OIDC ───

export type OidcProviderDraft = {
  slug: string
  name: string
  kind: 'google' | 'microsoft' | 'okta' | 'oidc'
  issuer: string
  clientId: string
  clientSecret: string
  domains: string
  scopes: string
  autoLinkByEmail: boolean
  jitProvisioning: boolean
  enabled: boolean
}

export function oidcProviderBody(draft: OidcProviderDraft, existing?: { issuer: string }, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'idp-name')
  const slug = existing ? null : slugProblem(draft.slug, taken)
  if (slug) return reject(slug, 'idp-slug')
  const issuer = httpsProblem(draft.issuer, { query: false })
  if (issuer) return reject(issuer, 'idp-issuer')
  if (!draft.clientId.trim()) return reject('클라이언트 ID를 입력해 주세요.', 'idp-client-id')
  if (!draft.clientSecret.trim()) {
    if (!existing) return reject('클라이언트 비밀키를 입력해 주세요.', 'idp-secret')
    if (originChanged(existing.issuer, draft.issuer)) return reject(NEW_SECRET_NEEDED, 'idp-secret')
  }
  const parsed = parseDomains(draft.domains)
  if ('problem' in parsed) return reject(parsed.problem, 'idp-domains')
  const scopes = splitWords(draft.scopes)
  if (scopes.length > 50 || scopes.some((scope) => !/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(scope))) {
    return reject('요청 범위에 쓸 수 없는 글자가 있어요. openid profile email처럼 입력해 주세요.', 'idp-scopes')
  }
  return {
    ok: true as const,
    body: {
      slug: draft.slug,
      name,
      kind: draft.kind,
      issuer: draft.issuer.trim(),
      clientId: draft.clientId.trim(),
      clientSecret: secretOrKeep(draft.clientSecret),
      scopes: scopes.length ? scopes : ['openid', 'profile', 'email'],
      emailDomains: parsed.domains,
      autoLinkByEmail: draft.autoLinkByEmail,
      jitProvisioning: draft.jitProvisioning,
      // Turning an existing one on or off is the list's switch; a form left open must not undo it.
      enabled: existing ? undefined : draft.enabled,
    },
  }
}

// ─── External sign-in: SAML ───

export type SamlProviderDraft = {
  slug: string
  name: string
  entityId: string
  ssoUrl: string
  certificate: string
  domains: string
  autoLinkByEmail: boolean
  jitProvisioning: boolean
  wantAssertionsSigned: boolean
  enabled: boolean
}

export function samlProviderBody(draft: SamlProviderDraft, editing: boolean, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'saml-idp-name')
  const slug = editing ? null : slugProblem(draft.slug, taken)
  if (slug) return reject(slug, 'saml-idp-slug')
  if (!draft.entityId.trim()) return reject('제공자의 Entity ID를 입력해 주세요.', 'saml-idp-entity')
  const sso = httpsProblem(draft.ssoUrl)
  if (sso) return reject(sso, 'saml-idp-sso')
  const certificate = certificateProblem(draft.certificate)
  if (certificate) return reject(certificate, 'saml-idp-cert')
  const parsed = parseDomains(draft.domains)
  if ('problem' in parsed) return reject(parsed.problem, 'saml-idp-domains')
  return {
    ok: true as const,
    body: {
      slug: draft.slug,
      name,
      idpEntityId: draft.entityId.trim(),
      ssoUrl: draft.ssoUrl.trim(),
      idpCertificate: draft.certificate.trim(),
      emailDomains: parsed.domains,
      autoLinkByEmail: draft.autoLinkByEmail,
      jitProvisioning: draft.jitProvisioning,
      wantAssertionsSigned: draft.wantAssertionsSigned,
      enabled: editing ? undefined : draft.enabled,
    },
  }
}

// ─── Smart cards ───

export type AnchorDraft = { name: string; certificate: string; domains: string; revoked: string; enabled: boolean }

export function anchorBody(draft: AnchorDraft, editing: boolean) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'x509-name')
  const certificate = certificateProblem(draft.certificate)
  if (certificate) return reject(certificate, 'x509-certificate')
  const parsed = parseDomains(draft.domains, { max: 10_000, dotted: false })
  if ('problem' in parsed) return reject(parsed.problem, 'x509-domains')
  // One per line or comma: 0A:1B 2C is one serial written with separators.
  const serials = [...new Set(draft.revoked.split(/[\n,]+/).map((serial) => serial.replace(/[:\s]/g, '').toUpperCase()).filter(Boolean))]
  const wrong = serials.find((serial) => !/^[0-9A-F]{1,80}$/.test(serial))
  if (wrong) return reject(`‘${wrong}’은(는) 일련번호가 아니에요. 0~9와 A~F로 된 16진수를 입력해 주세요.`, 'x509-revoked')
  return {
    ok: true as const,
    body: {
      name,
      certificatePem: draft.certificate,
      allowedEmailDomains: parsed.domains,
      revokedSerials: serials,
      enabled: editing ? undefined : draft.enabled,
    },
  }
}

// ─── Token servers ───

export type ClaimSource = 'email' | 'name' | 'groups' | 'attribute'
export type ClaimRule = { name: string; source: ClaimSource; attribute?: string; scope?: string }
export type AuthServerDraft = { slug: string; name: string; description: string; audiences: string; scopes: string; ttl: string; rules: ClaimRule[] }

const PROTECTED_CLAIMS = new Set([
  '__proto__', 'constructor', 'prototype', 'iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'client_id', 'scp',
  'scope', 'gty', 'nonce', 'azp', 'at_hash', 'c_hash', 's_hash', 'auth_time', 'acr', 'amr', 'sid', 'cnf', 'active',
])

export function authServerBody(draft: AuthServerDraft, editing: boolean, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'cas-name')
  if (!editing) {
    if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(draft.slug)) return reject('식별자는 영문 소문자나 숫자로 시작하고 두 글자 이상이어야 해요. 하이픈도 쓸 수 있어요.', 'cas-slug')
    if (draft.slug === 'v1') return reject('v1은 기본 인가 서버가 쓰는 이름이에요. 다른 값을 입력해 주세요.', 'cas-slug')
    if (taken.includes(draft.slug)) return reject('이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.', 'cas-slug')
  }
  const audiences = splitLines(draft.audiences)
  if (!audiences.length) return reject('토큰을 받을 API의 주소나 이름을 하나 이상 입력해 주세요.', 'cas-audiences')
  if (audiences.length > 100 || audiences.some((value) => /\s/.test(value) || value.length > 2048)) {
    return reject('토큰 대상은 띄어쓰기 없이 한 줄에 하나씩, 100개까지 넣을 수 있어요.', 'cas-audiences')
  }
  const scopes = splitWords(draft.scopes)
  if (scopes.length > 100 || scopes.some((scope) => !/^[\x21\x23-\x5b\x5d-\x7e]{1,100}$/.test(scope))) {
    return reject('범위에 쓸 수 없는 글자가 있어요. payments:read처럼 영문과 기호로 입력해 주세요.', 'cas-scopes')
  }
  const ttl = wholeNumber(draft.ttl, 1, 86_400)
  if (ttl === null) return reject('유효 시간은 1초에서 86,400초(24시간) 사이의 정수여야 해요.', 'cas-ttl')
  const names = new Set<string>()
  const claimRules: ClaimRule[] = []
  for (const [index, rule] of draft.rules.entries()) {
    const claim = rule.name.trim()
    if (!/^[A-Za-z0-9_.:/-]{1,128}$/.test(claim)) return reject('클레임 이름은 영문, 숫자와 _ . : / - 만 쓸 수 있어요.', `cas-claim-${index}`)
    if (PROTECTED_CLAIMS.has(claim)) return reject(`‘${claim}’은(는) 토큰이 스스로 쓰는 이름이라 바꿀 수 없어요.`, `cas-claim-${index}`)
    if (names.has(claim)) return reject('같은 이름의 클레임이 이미 있어요.', `cas-claim-${index}`)
    names.add(claim)
    const attribute = rule.attribute?.trim() ?? ''
    if (rule.source === 'attribute' && !/^[A-Za-z0-9_.:-]{1,64}$/.test(attribute)) return reject('담을 사용자 속성의 이름을 입력해 주세요.', `cas-attribute-${index}`)
    const scope = rule.scope?.trim() ?? ''
    if (scope && !scopes.includes(scope)) return reject(`‘${scope}’은(는) 위의 범위 목록에 없어요. 먼저 범위에 추가해 주세요.`, `cas-scope-${index}`)
    claimRules.push({ name: claim, source: rule.source, ...(rule.source === 'attribute' ? { attribute } : {}), ...(scope ? { scope } : {}) })
  }
  return { ok: true as const, body: { slug: draft.slug, name, description: draft.description.trim(), audiences, scopes, claimRules, accessTokenTtlSeconds: ttl } }
}

export type TokenGrant = 'authorization_code' | 'client_credentials'
export type AccessRuleDraft = { name: string; clientIds: string[]; groupIds: string[]; grants: TokenGrant[] }

export function accessRuleBody(draft: AccessRuleDraft) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'cas-policy-name')
  if (!draft.clientIds.length) return reject('토큰을 받을 앱을 하나 이상 골라 주세요.', 'cas-policy-clients')
  if (!draft.grants.length) return reject('허용할 방식을 하나 이상 골라 주세요.', 'cas-policy-grants')
  // A server-to-server token has no user, so a rule with groups can never match it.
  if (draft.groupIds.length && draft.grants.includes('client_credentials')) {
    return reject('서버끼리 받는 토큰에는 사용자가 없어서 그룹으로 제한할 수 없어요. 그룹을 비우거나 정책을 나눠 주세요.', 'cas-policy-groups')
  }
  return { ok: true as const, body: { name, allowedClientIds: draft.clientIds, allowedGroupIds: draft.groupIds, allowedGrants: draft.grants } }
}

// ─── Cross-app access ───

export type CrossAppDraft = {
  name: string
  clientId: string
  issuer: string
  publicKey: string
  resources: string
  scopes: string
  delegation: boolean
  subject: string | null
  ttl: string
}

function publicKeyProblem(text: string): { jwk: JsonWebKey } | { problem: string } {
  let jwk: JsonWebKey
  try {
    jwk = JSON.parse(text) as JsonWebKey
  } catch {
    return { problem: text.trim() ? 'JSON 형식이 아니에요. {로 시작하는 JWK 전체를 붙여 넣어 주세요.' : '공개 키를 붙여 넣어 주세요.' }
  }
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return { problem: '키 하나의 JWK를 붙여 넣어 주세요.' }
  if ('keys' in jwk) return { problem: 'JWKS 전체가 아니라 keys 안의 키 하나만 붙여 넣어 주세요.' }
  if (['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some((field) => field in jwk)) return { problem: '비밀 키가 들어 있어요. 공개 키만 붙여 넣어 주세요.' }
  const fits = (jwk.alg === 'ES256' && jwk.kty === 'EC' && jwk.crv === 'P-256') || (jwk.alg === 'RS256' && jwk.kty === 'RSA')
  if (!fits) return { problem: 'alg가 ES256(P-256) 또는 RS256인 서명용 공개 키만 쓸 수 있어요. alg 값도 들어 있어야 해요.' }
  return { jwk }
}

export function crossAppBody(draft: CrossAppDraft) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'cross-app-name')
  if (!draft.clientId.trim()) return reject('토큰을 요청할 앱을 골라 주세요.', 'cross-app-client')
  if (!draft.issuer.trim()) return reject('앱이 서명할 때 쓰는 발급자 값을 입력해 주세요.', 'cross-app-issuer')
  const key = publicKeyProblem(draft.publicKey)
  if ('problem' in key) return reject(key.problem, 'cross-app-key')
  const resources = splitLines(draft.resources)
  if (!resources.length) return reject('접근할 리소스를 하나 이상 입력해 주세요.', 'cross-app-resources')
  if (resources.length > 100) return reject('리소스는 100개까지 넣을 수 있어요.', 'cross-app-resources')
  const scopes = splitWords(draft.scopes)
  if (scopes.length > 100 || scopes.some((scope) => !/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(scope))) {
    return reject('범위에 쓸 수 없는 글자가 있어요. files:read처럼 영문과 기호로 입력해 주세요.', 'cross-app-scopes')
  }
  const ttl = wholeNumber(draft.ttl, 1, 43_200)
  if (ttl === null) return reject('유효 시간은 1초에서 43,200초(12시간) 사이의 정수여야 해요.', 'cross-app-ttl')
  return {
    ok: true as const,
    body: {
      name,
      clientId: draft.clientId.trim(),
      issuer: draft.issuer.trim(),
      publicKeyJwk: key.jwk,
      allowedResources: resources,
      allowedScopes: scopes,
      allowUserDelegation: draft.delegation,
      allowedSubject: draft.delegation ? draft.subject : null,
      ttlSeconds: ttl,
    },
  }
}

// ─── Directory and RADIUS ───

export type ConnectorDraft = { name: string; slug: string; kind: 'active_directory' | 'openldap'; domains: string; syncGroups: boolean }

export function connectorBody(draft: ConnectorDraft, editing: boolean, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'dir-name')
  const slug = editing ? null : slugProblem(draft.slug, taken)
  if (slug) return reject(slug, 'dir-slug')
  const parsed = parseDomains(draft.domains, { max: 100 })
  if ('problem' in parsed) return reject(parsed.problem, 'dir-domains')
  const shared = { name, allowedDomains: parsed.domains, syncGroups: draft.syncGroups }
  return { ok: true as const, body: editing ? shared : { ...shared, slug: draft.slug, kind: draft.kind } }
}

/** What the last directory run did, from the counts the server keeps; null when there is nothing to tell. */
export function syncSummaryText(json: string | null): string | null {
  let counts: Record<string, unknown>
  try {
    counts = JSON.parse(json ?? '') as Record<string, unknown>
  } catch {
    return null
  }
  if (!counts || typeof counts !== 'object') return null
  const labels = [
    ['created', '추가', '명'],
    ['updated', '수정', '명'],
    ['deactivated', '비활성화', '명'],
    ['skipped', '건너뜀', '명'],
    ['groupsSynced', '그룹', '개'],
  ] as const
  const parts = labels.flatMap(([key, label, unit]) => (typeof counts[key] === 'number' && counts[key] ? [`${label} ${counts[key]}${unit}`] : []))
  return parts.join(' · ') || '바뀐 내용 없음'
}

/** The server compares whole addresses, so a range would silently match nobody. */
export function isIpAddress(value: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return value.split('.').every((part) => Number(part) <= 255)
  return value.includes(':') && URL.canParse(`http://[${value}]/`)
}

export type RadiusDraft = { name: string; nas: string; secret: string; ips: string; groupIds: string[]; requireOtp: boolean }

export function radiusBody(draft: RadiusDraft, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'radius-name')
  const nas = draft.nas.trim()
  if (!/^[\w.-]{1,128}$/.test(nas)) return reject('영문, 숫자와 . _ - 만 써서 128자까지 입력해 주세요.', 'radius-nas')
  if (taken.includes(nas)) return reject('다른 장비가 이미 쓰는 NAS 식별자예요.', 'radius-nas')
  if (draft.secret && (draft.secret.length < 16 || draft.secret.length > 512)) return reject('공유 비밀키는 16자 이상 512자 이하여야 해요.', 'radius-secret')
  const ips = splitWords(draft.ips)
  const wrong = ips.find((ip) => !isIpAddress(ip))
  if (wrong) return reject(wrong.includes('/') ? `‘${wrong}’ 같은 대역은 쓸 수 없어요. IP 주소를 하나씩 입력해 주세요.` : `‘${wrong}’은(는) IP 주소가 아니에요.`, 'radius-ips')
  if (ips.length > 100) return reject('IP 주소는 100개까지 넣을 수 있어요.', 'radius-ips')
  return {
    ok: true as const,
    body: { name, nasIdentifier: nas, sharedSecret: draft.secret || undefined, allowedIps: ips, allowedGroupIds: draft.groupIds, requireOtp: draft.requireOtp },
  }
}

// ─── Hooks and workflows ───

export type HookDraft = {
  slug: string
  name: string
  hookType: string
  endpointUrl: string
  secret: string
  timeout: string
  failMode: string
}

export function hookBody(draft: HookDraft, existing?: { endpointUrl: string }, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'hook-name')
  const slug = existing ? null : slugProblem(draft.slug, taken)
  if (slug) return reject(slug, 'hook-slug')
  const endpoint = httpsProblem(draft.endpointUrl)
  if (endpoint) return reject(endpoint, 'hook-endpoint')
  if (!draft.secret.trim()) {
    if (!existing) return reject('서명 비밀키를 입력해 주세요.', 'hook-secret')
    if (originChanged(existing.endpointUrl, draft.endpointUrl)) return reject(NEW_SECRET_NEEDED, 'hook-secret')
  }
  const timeoutMs = wholeNumber(draft.timeout, 500, 5000)
  if (timeoutMs === null) return reject('기다리는 시간은 500에서 5,000 사이의 정수여야 해요.', 'hook-timeout')
  return {
    ok: true as const,
    body: {
      ...(existing ? {} : { slug: draft.slug }),
      name,
      hookType: draft.hookType,
      endpointUrl: draft.endpointUrl.trim(),
      secret: secretOrKeep(draft.secret),
      timeoutMs,
      failMode: draft.failMode,
    },
  }
}

export type StepKind = 'add_to_group' | 'remove_from_group' | 'set_user_attribute' | 'revoke_user_sessions' | 'send_webhook'
export type WorkflowStep =
  | { kind: 'add_to_group' | 'remove_from_group'; groupId: string }
  | { kind: 'set_user_attribute'; key: string; value: string | number | boolean }
  | { kind: 'revoke_user_sessions' }
  | { kind: 'send_webhook'; url: string }
export type StepDraft = { id: string; kind: StepKind; groupId: string; key: string; valueType: 'string' | 'number' | 'boolean'; value: string; url: string }
export type WorkflowDraft = { name: string; trigger: string; outcome: 'any' | 'success' | 'failure' | 'denied'; steps: StepDraft[] }

export function stepDraft(id: string, step?: WorkflowStep): StepDraft {
  const value = step?.kind === 'set_user_attribute' ? step.value : ''
  return {
    id,
    kind: step?.kind ?? 'add_to_group',
    groupId: step && 'groupId' in step ? step.groupId : '',
    key: step?.kind === 'set_user_attribute' ? step.key : '',
    valueType: typeof value === 'boolean' ? 'boolean' : typeof value === 'number' ? 'number' : 'string',
    value: String(value),
    url: step?.kind === 'send_webhook' ? step.url : '',
  }
}

export function workflowBody(draft: WorkflowDraft, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'workflow-name')
  if (taken.includes(name)) return reject('같은 이름의 자동 작업이 이미 있어요.', 'workflow-name')
  const trigger = draft.trigger.trim()
  if (!trigger) return reject('시작할 이벤트를 골라 주세요.', 'workflow-event')
  if (trigger.length > 128 || !/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/.test(trigger)) {
    return reject('감사 로그에 나오는 이벤트 이름을 그대로 입력해 주세요. 예: identity.user.lockdown', 'workflow-event')
  }
  const steps: WorkflowStep[] = []
  for (const step of draft.steps) {
    switch (step.kind) {
      case 'add_to_group':
      case 'remove_from_group':
        if (!step.groupId) return reject('그룹을 골라 주세요.', `${step.id}-group`)
        steps.push({ kind: step.kind, groupId: step.groupId })
        break
      case 'set_user_attribute': {
        const key = step.key.trim()
        if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(key)) return reject('속성 이름은 영문, 숫자와 _ . : - 로 64자까지 쓸 수 있어요.', `${step.id}-key`)
        if (step.valueType === 'number' && (!step.value.trim() || !Number.isFinite(Number(step.value)))) return reject('숫자를 입력해 주세요.', `${step.id}-value`)
        steps.push({ kind: step.kind, key, value: step.valueType === 'number' ? Number(step.value) : step.valueType === 'boolean' ? step.value === 'true' : step.value })
        break
      }
      case 'send_webhook': {
        const problem = httpsProblem(step.url)
        if (problem) return reject(problem, `${step.id}-url`)
        steps.push({ kind: step.kind, url: step.url.trim() })
        break
      }
      case 'revoke_user_sessions':
        steps.push({ kind: step.kind })
    }
  }
  return { ok: true as const, body: { name, triggerEventType: trigger, conditionOutcome: draft.outcome === 'any' ? null : draft.outcome, steps } }
}

// ─── Server access ───

export type ServerTargetDraft = {
  name: string
  slug: string
  protocol: 'ssh' | 'rdp'
  hostname: string
  port: string
  principals: string
  groupIds: string[]
  ttl: string
  secret: string
  requireMfa: boolean
}

function isHostname(host: string): boolean {
  if (!host || host.length > 253) return false
  if (/^\[[0-9a-f:.]+\]$/i.test(host)) return URL.canParse(`https://${host}`)
  return host.replace(/\.$/, '').split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

export function serverTargetBody(draft: ServerTargetDraft, existing?: { hasBastionSecret: boolean }, taken: readonly string[] = []) {
  const name = draft.name.trim()
  if (!name) return reject('이름을 입력해 주세요.', 'pam-name')
  const slug = existing ? null : slugProblem(draft.slug, taken)
  if (slug) return reject(slug, 'pam-slug')
  const hostname = draft.hostname.trim()
  if (!isHostname(hostname)) return reject('서버 이름이나 IP 주소만 입력해 주세요. https://나 포트는 빼 주세요.', 'pam-host')
  const port = wholeNumber(draft.port, 1, 65_535)
  if (port === null) return reject('포트는 1에서 65535 사이의 정수여야 해요.', 'pam-port')
  const principals = [...new Set(draft.principals.split(/[,\n]+/).map((value) => value.trim()).filter(Boolean))]
  if (!principals.length) return reject('접속할 때 쓸 서버 계정을 하나 이상 입력해 주세요.', 'pam-principals')
  if (principals.length > 64 || principals.some((value) => !/^[\p{L}\p{N}_.@+ $\\-]{1,128}$/u.test(value))) {
    return reject('서버 계정은 글자, 숫자와 _ . @ + $ \\ - 로 64개까지 넣을 수 있어요.', 'pam-principals')
  }
  if (!draft.groupIds.length) return reject('접속을 허용할 그룹을 하나 이상 골라 주세요.', 'pam-groups')
  if (draft.groupIds.length > 64) return reject('그룹은 64개까지 고를 수 있어요.', 'pam-groups')
  // Asked in minutes, stored in seconds; rounding gives back a stored value that is not a whole minute.
  const seconds = Math.round(Number(draft.ttl) * 60)
  if (draft.protocol === 'ssh' && !(seconds >= 60 && seconds <= 28_800)) return reject('유효 시간은 1분에서 480분(8시간) 사이여야 해요.', 'pam-ttl')
  if (draft.protocol === 'rdp') {
    if (!draft.secret && !existing?.hasBastionSecret) return reject('접속 게이트웨이와 함께 쓸 비밀키를 입력해 주세요.', 'pam-secret')
    if (draft.secret && (draft.secret.length < 32 || draft.secret.length > 512)) return reject('비밀키는 32자 이상 512자 이하여야 해요.', 'pam-secret')
  }
  return {
    ok: true as const,
    body: {
      slug: draft.slug,
      name,
      protocol: draft.protocol,
      hostname,
      port,
      allowedPrincipals: principals,
      allowedGroupIds: draft.groupIds,
      requireMfa: draft.requireMfa,
      maxTtlSeconds: draft.protocol === 'ssh' ? seconds : undefined,
      bastionSecret: draft.protocol === 'rdp' && draft.secret ? draft.secret : undefined,
    },
  }
}
