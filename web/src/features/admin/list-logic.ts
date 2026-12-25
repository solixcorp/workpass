import { ORIGIN_LABELS } from '../audit/types'

/**
 * Which field of the account list to search for what was typed: an address has an "@", a name has Korean or a
 * space, and plain letters may be either, so the second is tried when the first finds nobody.
 */
export function userSearchFields(term: string): Array<'email' | 'name'> {
  if (term.includes('@')) return ['email']
  return /[^\x21-\x7e]/.test(term) ? ['name'] : ['email', 'name']
}

/**
 * Leaves out records of merely reading a list or an item (the console makes them just by being opened).
 * A refused or failed read stays: that one is worth seeing.
 */
export const HIDE_READS = '(outcome = "failure" or (type not endswith ".list" and type not endswith ".read"))'

export type AuditFilters = { type: string; result: string; range: string; q: string; user: string; role: string; reads: boolean; origin?: string }
export const NO_AUDIT_FILTERS: AuditFilters = { type: 'all', result: 'all', range: 'all', q: '', user: '', role: 'any', reads: false }

export const AUDIT_RANGES = [
  { value: 'all', label: '전체 기간', ms: 0 },
  { value: '1h', label: '최근 1시간', ms: 3_600_000 },
  { value: '24h', label: '최근 24시간', ms: 86_400_000 },
  { value: '7d', label: '최근 7일', ms: 7 * 86_400_000 },
  { value: '30d', label: '최근 30일', ms: 30 * 86_400_000 },
]

/** A search that uses the query language (fields and operators) rather than plain words. */
export const looksLikeQuery = (text: string) => /[=~<>!]|\b(and|or|not|in|startswith|endswith)\b/i.test(text)

/** The filters an address holds; anything it does not say, or says wrongly, is the default. */
export function auditFiltersFrom(search: Record<string, unknown>, types: readonly string[]): AuditFilters {
  const text = (name: string) => (typeof search[name] === 'string' ? (search[name] as string) : '')
  const pick = (name: string, allowed: readonly string[], fallback: string) => (allowed.includes(text(name)) ? text(name) : fallback)
  const origin = pick('origin', Object.keys(ORIGIN_LABELS), '')
  return {
    type: pick('type', types, 'all'),
    result: pick('result', ['success', 'failure', 'started'], 'all'),
    range: pick('range', AUDIT_RANGES.map((entry) => entry.value), 'all'),
    q: text('q'),
    user: text('user'),
    role: pick('role', ['actor', 'target'], 'any'),
    reads: text('reads') === 'show',
    ...(origin ? { origin } : {}),
  }
}

/** The address for these filters: only what differs from the default. */
export function auditSearch(filters: AuditFilters): Record<string, string | undefined> {
  return {
    type: filters.type === 'all' ? undefined : filters.type,
    result: filters.result === 'all' ? undefined : filters.result,
    range: filters.range === 'all' ? undefined : filters.range,
    q: filters.q || undefined,
    user: filters.user || undefined,
    role: filters.user && filters.role !== 'any' ? filters.role : undefined,
    reads: filters.reads ? 'show' : undefined,
    origin: filters.origin || undefined,
  }
}

/** Reading events are left out of plain browsing only: a search shows everything it matches. */
export const hidesReads = (filters: AuditFilters) => !filters.reads && !filters.q

/** The query string of `GET /api/admin/audit-events` for these filters. */
export function auditParams(
  filters: AuditFilters,
  options: { page: number; limit: number; userId?: string; prefix?: string; trace: string | null; now: number },
): URLSearchParams {
  const params = new URLSearchParams({ page: String(options.page), limit: String(options.limit) })
  if (options.userId) params.set('userId', options.userId)
  if (options.prefix) params.set('eventPrefix', options.prefix)
  if (filters.result !== 'all') params.set('outcome', filters.result)
  if (filters.origin) params.set('origin', filters.origin)
  const range = AUDIT_RANGES.find((entry) => entry.value === filters.range)
  if (range?.ms) params.set('from', new Date(options.now - range.ms).toISOString())
  const trace = looksLikeQuery(filters.q) ? null : options.trace
  if (trace) params.set('trace', trace)
  else if (filters.q) params.set(looksLikeQuery(filters.q) ? 'query' : 'q', filters.q)
  if (hidesReads(filters)) params.set('query', HIDE_READS)
  if (filters.user && !options.userId) {
    params.set(filters.role === 'actor' ? 'actorUserId' : filters.role === 'target' ? 'targetUserId' : 'userId', filters.user)
  }
  return params
}

/** "12명"; a dash when the answer did not count. */
export const memberCount = ({ memberCount: count }: { memberCount?: number }) => (count === undefined ? '—' : `${count.toLocaleString('ko-KR')}명`)

/** The address value of the people list that shows only those who have not set a password. */
export const NO_PASSWORD = 'no-password'

/** The request for that list: the server pages and searches it. */
export function withoutPasswordPath(search: string, limit: number, offset: number): string {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset), ...(search ? { q: search } : {}) })
  return `/api/admin/users-without-password?${params}`
}

/** Requests that wait on someone come first; within each part the newest first. */
export function waitingFirst<T extends { status: string; createdAt: string }>(requests: readonly T[]): T[] {
  return [...requests].sort((a, b) => Number(b.status === 'pending') - Number(a.status === 'pending') || b.createdAt.localeCompare(a.createdAt))
}

/** Whether what was typed is in any of these, however it is capitalized; nothing typed matches all. */
export function matchesText(term: string, ...values: Array<string | null | undefined>): boolean {
  const wanted = term.trim().toLowerCase()
  return !wanted || values.some((value) => value?.toLowerCase().includes(wanted))
}

export type AppFilters = { term: string; category: string; kind: string; state: string }

/** The applications list after its search and choices; `all` leaves a choice open, `none` is "no category". */
export function filterApps<T extends { name: string; slug: string; binding: string | null; protocol: string; categoryGroup: string | null; enabled: boolean }>(
  apps: readonly T[],
  { term, category, kind, state }: AppFilters,
): T[] {
  return apps.filter(
    (app) =>
      (category === 'all' || (category === 'none' ? !app.categoryGroup : app.categoryGroup === category)) &&
      (kind === 'all' || app.protocol === kind) &&
      (state === 'all' || app.enabled === (state === 'on')) &&
      matchesText(term, app.name, app.slug, app.binding),
  )
}

/** What turning an app off takes away, said the same way in the list and in the bulk bar. */
export const TURN_OFF_EFFECT = '사용자 포털에서 사라지고 이 앱으로 로그인할 수 없게 돼요. OIDC 앱은 이미 내준 토큰도 폐기돼요. 설정은 남아 있어서 다시 켤 수 있어요.'

export type Threat = 'failedSignIns' | 'riskStepUps' | 'riskDenied' | 'locationViolations' | 'lockdowns'

const only = (type: string) => ({ q: `type = "${type}"`, range: '30d' })

/** The audit log's address for each signal of the overview, matching what the server counted (30 days). */
export const THREAT_SEARCH: Record<Threat, Record<string, string>> = {
  failedSignIns: { type: 'authentication', result: 'failure', range: '30d' },
  riskStepUps: only('authentication.fingerprint.risk_step_up'),
  riskDenied: only('authentication.fingerprint.risk_deny'),
  locationViolations: only('authentication.session.location_violation'),
  lockdowns: only('identity.user.lockdown'),
}
