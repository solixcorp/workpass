import { ApiError } from '@/lib/api'

/** The server's own words when it answered in Korean, else ours. */
export const serverText = (error: unknown, fallback: string) =>
  error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : fallback

/** The origin of an https address, or null when it is not one. */
export function httpsOrigin(value: string): string | null {
  try {
    const url = new URL(value.trim())
    return url.protocol === 'https:' && !url.username && !url.password ? url.origin : null
  } catch {
    return null
  }
}

export const SLUG_HINT = '영문 소문자, 숫자, 하이픈. 만든 뒤에는 바꿀 수 없어요.'

/** An identifier made from the name while the administrator has not typed one. */
export const suggestSlug = (name: string) =>
  name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63).replace(/-+$/, '')

/** What is wrong with a new identifier, or null. `taken` are the ones in use. */
export function slugProblem(slug: string, taken: readonly string[], min = 1): string | null {
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(slug) || slug.length < min) {
    return `식별자는 영문 소문자, 숫자, 하이픈으로 ${min}~63자까지 쓸 수 있고, 하이픈으로 시작하거나 끝날 수 없어요.`
  }
  return taken.includes(slug) ? '이미 쓰고 있는 식별자예요.' : null
}

/** One value per line, or separated by commas or spaces; each once. */
export const splitList = (value: string) => [...new Set(value.split(/[\s,]+/).filter(Boolean))]

export type Prepared<T> = { error: string } | { error: null; body: T }
const problem = (error: string) => ({ error })

// Audit log streams (src/siem/streaming.ts)

export type SiemProvider = 'splunk_hec' | 'datadog' | 'sentinel' | 'https_jsonl'
export type SiemStream = {
  id: string
  slug: string
  name: string
  provider: SiemProvider
  endpoint_url: string
  workspace_id: string | null
  cursor_occurred_at: string | null
  delivered_count: number
  failed_count: number
  last_delivered_at: string | null
  last_error: string | null
  enabled: boolean
  eventTypes: string[]
}
export type SiemDraft = {
  name: string
  slug: string
  provider: SiemProvider
  endpointUrl: string
  workspaceId: string
  secret: string
  eventTypes: string
}

/** Why the stored secret cannot be used any more, or null: it stays with the receiver it was given for. */
export function siemSecretReason(draft: Pick<SiemDraft, 'endpointUrl' | 'provider'>, stored: Pick<SiemStream, 'endpoint_url' | 'provider'>): string | null {
  if (draft.provider !== stored.provider) return '받는 도구를 바꿨으니 새 인증 키를 입력하세요.'
  const origin = httpsOrigin(draft.endpointUrl)
  return origin && origin !== httpsOrigin(stored.endpoint_url) ? '받는 주소의 서버가 바뀌었으니 새 인증 키를 입력하세요.' : null
}

/** What to send. `enabled` is left out: a new stream starts off, an edited one stays as it is. */
export function prepareSiem(draft: SiemDraft, stored: SiemStream | null, taken: readonly string[]): Prepared<Record<string, unknown>> {
  if (!draft.name.trim()) return problem('이름을 입력하세요.')
  if (!stored) {
    const slug = slugProblem(draft.slug, taken)
    if (slug) return problem(slug)
  }
  if (!httpsOrigin(draft.endpointUrl)) return problem('받는 주소는 https://로 시작해야 해요.')
  if (draft.provider === 'sentinel' && !draft.workspaceId.trim()) return problem('워크스페이스 ID를 입력하세요.')
  const secret = draft.secret.trim()
  if (!secret) {
    const reason = stored ? siemSecretReason(draft, stored) : '인증 키를 입력하세요.'
    if (reason) return problem(reason)
  } else if (draft.provider === 'sentinel' && !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(secret)) {
    return problem('Sentinel 공유 키는 Base64 형식이어야 해요. Azure에 표시된 키를 그대로 붙여 넣으세요.')
  }
  return {
    error: null,
    body: {
      ...(stored ? {} : { slug: draft.slug }),
      name: draft.name.trim(),
      provider: draft.provider,
      endpointUrl: draft.endpointUrl.trim(),
      ...(draft.provider === 'sentinel' ? { workspaceId: draft.workspaceId.trim() } : {}),
      ...(secret ? { secret } : {}),
      eventTypes: splitList(draft.eventTypes),
    },
  }
}

/** The delivery errors the server writes, in words an administrator can act on; anything else as it is. */
export function siemErrorText(error: string): string {
  const status = /^Receiver returned HTTP (\d+)$/.exec(error)?.[1]
  if (status === '401' || status === '403') return `받는 쪽이 인증 키를 거절했어요 (HTTP ${status}).`
  if (status === '404') return '받는 주소를 찾을 수 없어요 (HTTP 404).'
  if (status) return `받는 쪽이 오류로 답했어요 (HTTP ${status}).`
  if (/timeout|timed out|aborted/i.test(error)) return '받는 쪽이 제시간에 답하지 않았어요.'
  if (/^SIEM endpoint /.test(error)) return '받는 주소가 공개된 https 주소가 아니에요.'
  if (/internal error|network|connect|fetch failed|dns/i.test(error)) return '받는 주소에 연결하지 못했어요.'
  return error
}

// Web apps behind the gateway (src/gateway/proxy.ts)

export type GatewayApp = {
  id: string
  slug: string
  name: string
  upstream_origin: string
  allowed_group_ids: string[]
  require_mfa: boolean
  enabled: boolean
  header_user: string
  header_email: string
  header_name: string
  header_groups: string
}
export const GATEWAY_HEADERS = [
  { key: 'header_user', label: '사용자 ID', initial: 'X-Remote-User' },
  { key: 'header_email', label: '이메일', initial: 'X-Remote-Email' },
  { key: 'header_name', label: '이름', initial: 'X-Remote-Name' },
  { key: 'header_groups', label: '그룹 ID', initial: 'X-Remote-Groups' },
] as const
export type GatewayDraft = {
  name: string
  slug: string
  upstream: string
  access: 'everyone' | 'groups'
  groups: string[]
  requireMfa: boolean
  secret: string
  headers: Record<(typeof GATEWAY_HEADERS)[number]['key'], string>
}

export function gatewaySecretReason(upstream: string, stored: Pick<GatewayApp, 'upstream_origin'>): string | null {
  const origin = httpsOrigin(upstream)
  return origin && origin !== stored.upstream_origin ? '앱 주소가 바뀌었으니 새 서명 키를 입력하세요.' : null
}

export function prepareGateway(draft: GatewayDraft, stored: GatewayApp | null, taken: readonly string[]): Prepared<Record<string, unknown>> {
  if (!draft.name.trim()) return problem('이름을 입력하세요.')
  if (!stored) {
    const slug = slugProblem(draft.slug, taken)
    if (slug) return problem(slug)
  }
  const origin = httpsOrigin(draft.upstream)
  if (!origin || !/^https:\/\/[^/?#]+\/?$/i.test(draft.upstream.trim())) return problem('앱 주소는 https://app.example.com처럼 경로 없이 입력하세요.')
  // An empty list means everyone to the server, so "chosen groups" with none chosen must never be sent.
  if (draft.access === 'groups' && draft.groups.length === 0) return problem('허용할 그룹을 하나 이상 고르세요.')
  if (draft.groups.length > 100) return problem('그룹은 100개까지 고를 수 있어요.')
  if (draft.secret && (draft.secret.length < 32 || draft.secret.length > 4096)) return problem('서명 키는 32자 이상이어야 해요.')
  if (!draft.secret) {
    const reason = stored ? gatewaySecretReason(draft.upstream, stored) : '서명 키를 입력하거나 새로 만드세요.'
    if (reason) return problem(reason)
  }
  const headers = GATEWAY_HEADERS.map((header) => draft.headers[header.key].trim())
  if (headers.some((header) => !/^X-[A-Za-z0-9-]{1,62}$/.test(header))) return problem('헤더 이름은 X-로 시작하고 영문, 숫자, 하이픈만 쓸 수 있어요.')
  const names = headers.map((header) => header.toLowerCase())
  if (new Set(names).size !== names.length) return problem('헤더 이름은 서로 달라야 해요.')
  if (names.includes('x-workpass-gateway-token')) return problem('X-WorkPass-Gateway-Token은 서명에 쓰는 헤더라 고를 수 없어요.')
  return {
    error: null,
    body: {
      ...(stored ? {} : { slug: draft.slug }),
      name: draft.name.trim(),
      upstream_origin: origin,
      allowed_group_ids: draft.access === 'groups' ? draft.groups : [],
      require_mfa: draft.requireMfa,
      ...Object.fromEntries(GATEWAY_HEADERS.map((header, index) => [header.key, headers[index]])),
      ...(draft.secret ? { secret: draft.secret } : {}),
    },
  }
}

/** A signing key for the gateway: 32 random bytes, as 64 letters and digits. */
export const newSigningKey = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, '0')).join('')

// Claim release (src/claims/release-policy.ts)

export function prepareAllowlist(limited: boolean, text: string): Prepared<string[] | null> {
  if (!limited) return { error: null, body: null }
  const names = splitList(text)
  if (names.length > 32) return problem('속성 이름은 32개까지 적을 수 있어요.')
  const wrong = names.find((name) => !/^[A-Za-z0-9_.:-]{1,64}$/.test(name))
  return wrong ? problem(`‘${wrong}’은(는) 속성 이름으로 쓸 수 없어요. 영문, 숫자, _ . : - 만 쓸 수 있어요.`) : { error: null, body: names }
}

// On-premises jobs (src/opp/routes.ts)

export function prepareJob(action: string, target: string, payload: string): Prepared<Record<string, unknown>> {
  let value: unknown
  try {
    value = JSON.parse(payload)
  } catch {
    return problem('보낼 내용이 올바른 JSON이 아니에요.')
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return problem('보낼 내용은 { }로 감싼 JSON 객체여야 해요.')
  if (JSON.stringify(value).length > 65536) return problem('보낼 내용이 너무 커요. 64KB까지 보낼 수 있어요.')
  return { error: null, body: { action, payload: value, ...(target.trim() ? { targetExternalId: target.trim() } : {}) } }
}

// Device rules (src/posture/routes.ts)

export type PostureRule = {
  require_managed: number
  require_disk_encrypted: number
  require_edr_healthy: number
  allowed_os_families: string
  max_risk_score: number
  enforcement_mode: 'observe' | 'enforce'
  updated_at: string
}
export const OS_LABELS = { macos: 'macOS', windows: 'Windows', linux: 'Linux', ios: 'iOS', android: 'Android' } as const
export type OsFamily = keyof typeof OS_LABELS

export function ruleSystems(rule: Pick<PostureRule, 'allowed_os_families'>): OsFamily[] {
  try {
    const value: unknown = JSON.parse(rule.allowed_os_families)
    return Array.isArray(value) ? value.filter((os): os is OsFamily => typeof os === 'string' && os in OS_LABELS) : []
  } catch {
    return []
  }
}

/** What a device has to be, in short labels. A limit of 100 lets every score through. */
export function ruleConditions(rule: PostureRule): string[] {
  const systems = ruleSystems(rule)
  return [
    ...(rule.require_managed ? ['회사가 관리하는 기기'] : []),
    ...(rule.require_disk_encrypted ? ['디스크 암호화'] : []),
    ...(rule.require_edr_healthy ? ['백신과 EDR 정상'] : []),
    ...(systems.length ? [systems.map((os) => OS_LABELS[os]).join(', ')] : []),
    ...(rule.max_risk_score < 100 ? [`위험 점수 ${rule.max_risk_score} 이하`] : []),
  ]
}

export type DeviceReport = {
  user_email: string
  os_family: string
  managed: number
  disk_encrypted: number
  edr_healthy: number
  risk_score: number
  reported_at: string
  expires_at: string
}
export type RuleDraft = {
  requireManaged: boolean
  requireDiskEncrypted: boolean
  requireEdrHealthy: boolean
  allowedOsFamilies: OsFamily[]
  maxRiskScore: number
  enforcementMode: 'observe' | 'enforce'
}

export const ruleDraft = (rule: PostureRule): RuleDraft => ({
  requireManaged: Boolean(rule.require_managed),
  requireDiskEncrypted: Boolean(rule.require_disk_encrypted),
  requireEdrHealthy: Boolean(rule.require_edr_healthy),
  allowedOsFamilies: ruleSystems(rule),
  maxRiskScore: rule.max_risk_score,
  enforcementMode: rule.enforcement_mode,
})

/** Whether this rule lets the person in, judged as the server does it: by their latest report that still counts. */
export function ruleLetsIn(rule: RuleDraft, email: string, reports: readonly DeviceReport[], now = Date.now()): boolean {
  if (rule.enforcementMode === 'observe') return true
  const latest = reports
    .filter((report) => report.user_email.toLowerCase() === email.toLowerCase() && Date.parse(report.expires_at) > now)
    .sort((a, b) => Date.parse(b.reported_at) - Date.parse(a.reported_at))[0]
  if (!latest) return false
  return (
    (!rule.requireManaged || Boolean(latest.managed)) &&
    (!rule.requireDiskEncrypted || Boolean(latest.disk_encrypted)) &&
    (!rule.requireEdrHealthy || Boolean(latest.edr_healthy)) &&
    (rule.allowedOsFamilies.length === 0 || (rule.allowedOsFamilies as string[]).includes(latest.os_family)) &&
    latest.risk_score <= rule.maxRiskScore
  )
}
