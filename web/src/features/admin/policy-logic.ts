/*
 * What the 정책 page says about policies and sends to the server. The server's own names (평판, 이벤트 매처,
 * 연결) stay out of the page: a policy is told by what it does and by where it is applied.
 */
import { eventLabel } from '@/lib/audit-labels'
import { appSubject } from '@/lib/governance'
import { canHoldRules } from '@/lib/integrations'
import type { Binding, BindingTarget, NotificationRule, Policy, PolicyType, Transport } from '@/lib/policies'

export const KINDS: Record<PolicyType, { title: string; help: string }> = {
  reputation: { title: '로그인 실패 막기', help: '로그인에 여러 번 실패하면 더 들어오지 못하게 해요.' },
  geoip: { title: '접속 위치 제한', help: '정한 나라나 통신망에서만 들어올 수 있어요.' },
  password_expiry: { title: '비밀번호 바꾸는 주기', help: '오래 쓴 비밀번호는 새로 정해야 해요.' },
  password_uniqueness: { title: '예전 비밀번호 금지', help: '최근에 쓴 비밀번호는 다시 못 써요.' },
  password: { title: '비밀번호 조건', help: '길이와 안전한 정도를 확인해요.' },
  event_matcher: { title: '알릴 일 고르기', help: '고른 일이 생기면 담당자에게 알려요.' },
  expression: { title: '직접 작성한 식', help: '식으로 통과할지 정해요.' },
}

export const KIND_ORDER: PolicyType[] = ['reputation', 'geoip', 'password_expiry', 'password_uniqueness', 'password', 'event_matcher', 'expression']

export const PLACES: Record<BindingTarget, string> = {
  login: '로그인할 때',
  application: '앱에 로그인할 때',
  password_entry: '비밀번호를 정할 때',
  notification_rule: '알림',
  user_write: '사용자 정보를 저장할 때',
}

/**
 * Where the server can actually check each kind. Anywhere else it fails, and by default a failed check
 * lets nobody through (src/policies/registry.ts); `user_write` is never checked at all.
 */
const FITS: Record<PolicyType, BindingTarget[]> = {
  reputation: ['login', 'application'],
  geoip: ['login'],
  password_expiry: ['login', 'application'],
  password_uniqueness: ['password_entry'],
  password: ['password_entry'],
  event_matcher: ['notification_rule'],
  expression: ['login', 'application', 'password_entry', 'notification_rule'],
}

export const placesFor = (type: PolicyType) => FITS[type] ?? []

/** What is wrong with a connection that is already there, or null. */
export function placeProblem(type: string | null, binding: Pick<Binding, 'target' | 'failureResult' | 'enabled'>): string | null {
  if (binding.target === 'user_write') return '이 자리는 아직 검사하지 않아요'
  if (!type || !binding.enabled || (FITS[type as PolicyType] ?? []).includes(binding.target)) return null
  return binding.failureResult === 'fail' ? '여기서는 검사할 수 없어 모두 막혀요' : '여기서는 검사할 수 없어요'
}

/* ── Events a person can ask to be told about ─────────────────────────────────────────── */

export const EVENTS = [
  { action: 'authentication.opaque.throttled', label: '비밀번호를 계속 틀려 로그인이 잠시 제한됨' },
  { action: 'identity.user.lockdown', label: '계정이 잠김' },
  { action: 'authentication.trusted_device.auto_revoke', label: '위험이 감지돼 신뢰한 기기가 해제됨' },
  { action: 'authentication.location.denied', label: '허용하지 않은 곳의 로그인이 차단됨' },
  { action: 'identity.user.role_change.success_or_failure', label: '사용자의 역할이 바뀜' },
  { action: 'admin.role.delegate_update', label: '관리 권한을 맡김' },
  { action: 'admin.setting.updated', label: '조직 설정이 바뀜' },
]

const eventName = (action: string) => EVENTS.find((event) => event.action === action)?.label ?? eventLabel(action)

const ACTION_LIST = /^action in \(("[A-Za-z0-9_.]+"(?:, ?"[A-Za-z0-9_.]+")*)\)$/

/** The actions a matcher is exactly a list of; null when it says more than that (an app, an address, a query). */
export function pickedActions(config: Record<string, unknown>): string[] | null {
  if (config.app || config.clientIp) return null
  if (config.action) return config.query ? null : [String(config.action)]
  const list = ACTION_LIST.exec(String(config.query ?? ''))
  return list ? [...list[1]!.matchAll(/"([^"]+)"/g)].map((match) => match[1]!) : null
}

/** One condition for any number of events: a single action, or a query naming them all. */
export function matcherFor(actions: string[]): Record<string, unknown> {
  if (actions.length === 1) return { action: actions[0] }
  return { query: `action in (${actions.map((action) => `"${action}"`).join(', ')})` }
}

/* ── The list ─────────────────────────────────────────────────────────────────────────── */

const regions = new Intl.DisplayNames(['ko'], { type: 'region' })

export function countryName(code: string) {
  const upper = code.toUpperCase()
  if (!/^[A-Z]{2}$/.test(upper)) return code
  return regions.of(upper) ?? upper
}

export const countryList = (text: string) => text.split(/[\s,]+/).filter(Boolean)

/** One sentence: what this policy does, with its own numbers. */
export function summary(policy: Pick<Policy, 'type' | 'config'>): string {
  const c = policy.config
  switch (policy.type) {
    case 'reputation': {
      const threshold = Number(c.threshold ?? -3)
      const who = c.check === 'ip' ? '같은 IP에서 ' : c.check === 'username' ? '한 계정에 ' : ''
      return threshold < 0 ? `${who}로그인을 ${-threshold}번 실패하면 막아요` : `${who}로그인 점수가 ${threshold} 이하면 막아요`
    }
    case 'geoip': {
      const parts: string[] = []
      if (Array.isArray(c.countries) && c.countries.length) parts.push(`${(c.countries as string[]).map(countryName).join(', ')}에서만`)
      if (Array.isArray(c.asns) && c.asns.length) parts.push(`${parts.length ? '또는 ' : ''}통신망 ${(c.asns as number[]).join(', ')}에서만`)
      if (typeof c.maxDistanceKm === 'number') parts.push(`평소 위치에서 ${c.maxDistanceKm}km 안에서만`)
      if (c.checkImpossibleTravel === true) parts.push('갈 수 없는 거리의 로그인은 차단')
      return parts.join(' · ') || '조건이 없어요'
    }
    case 'event_matcher': {
      const picked = pickedActions(c)
      if (picked) return picked.map(eventName).join(', ')
      return [c.action && eventName(String(c.action)), c.app && `분류 ${String(c.app)}`, c.clientIp && `IP ${String(c.clientIp)}`, c.query].filter(Boolean).join(' · ') || '조건이 없어요'
    }
    case 'password_expiry':
      return `${String(c.days ?? 180)}일마다 비밀번호를 바꿔요${c.denyOnly === true ? ' (지나면 로그인만 막아요)' : ''}`
    case 'password_uniqueness':
      return `최근 비밀번호 ${String(c.count ?? 5)}개는 다시 못 써요`
    case 'password':
      return `${String(c.minLength ?? 12)}자 이상${c.checkHibp === true ? ' · 유출된 비밀번호 거절' : ''}${c.checkStrength === true ? ' · 쉬운 비밀번호 거절' : ''}`
    case 'expression':
      return String(c.expression ?? '').split('\n')[0]!.slice(0, 80)
  }
}

export type AppRow = { slug: string; name: string; protocol: string; binding: string | null; protected?: boolean }

/** The app a connection's subject stands for: its card (`app:…`) or its sign-in (`oidc:…`). */
export const appFor = <T extends AppRow>(apps: readonly T[], subject: string) =>
  apps.find((app) => subject === `app:${app.slug}` || subject === appSubject(app))

export type AppChoice = { subject: string; name: string; note: string | null; blocked: boolean }

/**
 * The apps a policy can be applied to, under the subject their sign-in is checked by. WorkPass's own is not
 * one of them: its sign-in is the 로그인 place, and a rule on the app could shut everyone out.
 */
export function appChoices(apps: readonly AppRow[]): AppChoice[] {
  return apps.filter((app) => !app.protected).map((app) => {
    const subject = appSubject(app)
    const blocked = !canHoldRules(subject)
    const note = blocked
      ? '식별 값에 특수 문자가 있어 고를 수 없어요'
      : app.protocol === 'bookmark'
        ? '링크만 있는 앱은 목록에서 숨겨질 뿐이에요'
        : app.protocol === 'swa'
          ? '이 앱에 접근 정책이 있을 때만 검사해요'
          : null
    return { subject, name: app.name, note, blocked }
  })
}

export type Place = { id: string; target: BindingTarget; text: string; problem: string | null; off: boolean }

type Names = { rules?: readonly Pick<NotificationRule, 'id' | 'name' | 'transports'>[]; apps?: readonly AppRow[] }

export const destinations = (transports: readonly Transport[]) =>
  transports.map((transport) => (transport.kind === 'email' ? transport.to : transport.url)).join(', ')

/** What one connection is applied to, in words. */
export function placeText(binding: Pick<Binding, 'target' | 'targetRef'>, names: Names): string {
  if (binding.target === 'application') return `${appFor(names.apps ?? [], binding.targetRef)?.name ?? binding.targetRef}에 로그인할 때`
  if (binding.target === 'notification_rule') {
    const rule = names.rules?.find((entry) => entry.id === binding.targetRef)
    return rule ? `${destinations(rule.transports)}에 알림` : names.rules ? '삭제된 알림' : '알림'
  }
  return PLACES[binding.target] ?? binding.target
}

/** Where one policy is applied, one entry per connection. */
export function placesOf(policy: Pick<Policy, 'id' | 'type'>, bindings: readonly Binding[], names: Names): Place[] {
  return bindings
    .filter((binding) => binding.policyId === policy.id)
    .map((binding) => {
      // A notice whose address was deleted goes nowhere.
      const gone = binding.target === 'notification_rule' && names.rules && !names.rules.some((rule) => rule.id === binding.targetRef)
      return {
        id: binding.id,
        target: binding.target,
        text: placeText(binding, names),
        problem: gone ? '받을 곳이 없어요' : placeProblem(policy.type, binding),
        off: !binding.enabled,
      }
    })
}

/** What a connection applies: its policy, or the group or user condition it carries. */
export function bindingPolicy(binding: Pick<Binding, 'policyName' | 'bindGroupId' | 'bindUserId'>) {
  return binding.policyName ?? (binding.bindGroupId ? '그룹 조건' : binding.bindUserId ? '사용자 조건' : '—')
}

/** The line under a policy: each place once. */
export function placesLine(places: readonly Place[]): string {
  return [...new Set(places.map((place) => `${place.text}${place.off ? ' (꺼 둠)' : ''}`))].join(' · ')
}

/**
 * What to ask before a policy starts to apply somewhere it can keep people out; null when it cannot.
 * A password rule or a notice never stops anyone signing in.
 */
export function lockWarning(type: PolicyType | string, targets: readonly BindingTarget[]): string | null {
  if (type === 'password' || type === 'password_uniqueness' || type === 'event_matcher') return null
  const login = targets.includes('login')
  if (!login && !targets.includes('application')) return null
  const who = login ? '모든 사용자가 로그인할 때 검사해요. 관리자인 나도 포함이에요.' : '이 앱에 로그인하는 모든 사용자를 검사해요.'
  const risk: Partial<Record<PolicyType, string>> = {
    geoip: '조건에 맞지 않는 곳에서는 아무도 들어올 수 없어요.',
    reputation: '여러 번 틀린 사람과, 같은 IP를 쓰는 사람도 한동안 들어오지 못할 수 있어요.',
    password_expiry: '비밀번호가 오래된 사람은 새로 정하기 전까지 들어오지 못해요.',
    expression: '식이 틀리거나 오류가 나면 아무도 들어오지 못할 수 있어요.',
  }
  return `${who} ${risk[type as PolicyType] ?? ''}`.trim()
}

/** True when the country the administrator is in now is not one the form allows. */
export function leavesOut(countries: string, asns: string, here: string | null | undefined) {
  const allowed = countryList(countries).map((code) => code.toUpperCase())
  return Boolean(here) && allowed.length > 0 && countryList(asns).length === 0 && !allowed.includes(here!.toUpperCase())
}

/* ── Making and editing ───────────────────────────────────────────────────────────────── */

export type Recipe = { type: PolicyType; title: string; help: string; name: string; target: BindingTarget }

/** The things people come to this page to do. */
export const RECIPES: Recipe[] = [
  { type: 'reputation', title: '로그인에 계속 실패하면 막기', help: '비밀번호를 여러 번 틀리는 곳을 차단해요.', name: 'block-failed-signins', target: 'login' },
  { type: 'geoip', title: '정한 나라에서만 로그인', help: '다른 나라에서 들어오는 로그인을 막아요.', name: 'allowed-countries', target: 'login' },
  { type: 'event_matcher', title: '중요한 일이 생기면 담당자에게 알리기', help: '계정 잠김, 권한 변경 같은 일을 이메일이나 웹훅으로 보내요.', name: 'notify-security', target: 'notification_rule' },
  { type: 'password_expiry', title: '비밀번호를 주기적으로 바꾸게 하기', help: '정한 날이 지나면 새 비밀번호를 정해요.', name: 'password-expiry', target: 'login' },
  { type: 'password_uniqueness', title: '예전 비밀번호 다시 못 쓰게 하기', help: '최근에 쓴 비밀번호를 거절해요.', name: 'no-password-reuse', target: 'password_entry' },
]

/** A name not taken yet: the server wants one per policy and per notice. */
export function freeName(base: string, taken: readonly string[]) {
  if (!taken.includes(base)) return base
  let n = 2
  while (taken.includes(`${base}-${n}`)) n += 1
  return `${base}-${n}`
}

export type Draft = Record<string, string | boolean>

export const EMPTY: Record<PolicyType, Draft> = {
  reputation: { check: 'both', failures: '3' },
  geoip: { countries: 'KR', asns: '', maxDistanceKm: '', checkImpossibleTravel: false },
  password_expiry: { days: '180', denyOnly: false },
  password_uniqueness: { count: '5' },
  event_matcher: { events: '' },
  password: { minLength: '12', checkHibp: false, checkStrength: false },
  expression: { expression: '' },
}

export function toDraft(policy: Pick<Policy, 'type' | 'config'>): Draft {
  const c = policy.config
  switch (policy.type) {
    case 'reputation': {
      const threshold = Number(c.threshold ?? -3)
      const check = String(c.check ?? 'both')
      // A score of zero or above is not a number of failures: it stays the score it is.
      return threshold < 0 ? { check, failures: String(-threshold) } : { check, threshold: String(threshold) }
    }
    case 'geoip':
      return {
        countries: Array.isArray(c.countries) ? (c.countries as string[]).join(', ') : '',
        asns: Array.isArray(c.asns) ? (c.asns as number[]).join(', ') : '',
        maxDistanceKm: typeof c.maxDistanceKm === 'number' ? String(c.maxDistanceKm) : '',
        checkImpossibleTravel: c.checkImpossibleTravel === true,
      }
    case 'password_expiry':
      return { days: String(c.days ?? 180), denyOnly: c.denyOnly === true }
    case 'password_uniqueness':
      return { count: String(c.count ?? 5) }
    case 'event_matcher': {
      const picked = pickedActions(c)
      // Events that are not offered in the list are edited as written, so none is lost.
      if (picked?.every((action) => EVENTS.some((event) => event.action === action))) return { events: picked.join(' ') }
      return { action: String(c.action ?? ''), app: String(c.app ?? ''), clientIp: String(c.clientIp ?? ''), query: String(c.query ?? '') }
    }
    case 'password':
      return { minLength: String(c.minLength ?? 12), checkHibp: c.checkHibp === true, checkStrength: c.checkStrength === true }
    case 'expression':
      return { expression: String(c.expression ?? '') }
  }
}

/** The picked events as written conditions, for someone who wants to say more than the list can. */
export function writtenDraft(draft: Draft): Draft {
  const picked = String(draft.events ?? '').split(' ').filter(Boolean)
  const config = picked.length ? matcherFor(picked) : {}
  return { action: String(config.action ?? ''), app: '', clientIp: '', query: String(config.query ?? '') }
}

function int(value: string, label: string, min: number, max: number): number {
  const n = Number(value)
  if (value.trim() === '' || !Number.isInteger(n) || n < min || n > max) throw new Error(`${label}: ${min}에서 ${max} 사이의 정수로 입력해 주세요.`)
  return n
}

/** The config the server validates, from the form; throws the sentence to show. */
export function toConfig(type: PolicyType, d: Draft, previous: Record<string, unknown> = {}): Record<string, unknown> {
  switch (type) {
    case 'reputation':
      return { check: d.check, threshold: 'failures' in d ? -int(String(d.failures), '실패 횟수', 1, 100) : int(String(d.threshold), '기준 점수', -100, 100) }
    case 'geoip': {
      const countries = countryList(String(d.countries))
      if (countries.some((entry) => !/^[A-Za-z]{2}$/.test(entry))) throw new Error('나라는 KR, US처럼 두 글자 코드로 입력해 주세요.')
      const asns = countryList(String(d.asns)).map((entry) => int(entry, '통신망 번호', 1, 4_294_967_295))
      const maxDistance = String(d.maxDistanceKm).trim()
      const config: Record<string, unknown> = { ...previous, countries: countries.map((code) => code.toUpperCase()), asns, checkImpossibleTravel: d.checkImpossibleTravel === true }
      if (maxDistance) config.maxDistanceKm = int(maxDistance, '거리', 1, 20_000)
      else delete config.maxDistanceKm
      if (!countries.length && !asns.length && !maxDistance && d.checkImpossibleTravel !== true) throw new Error('나라, 통신망, 거리 중 하나는 정해 주세요.')
      return config
    }
    case 'password_expiry':
      return { days: int(String(d.days), '날 수', 1, 3650), denyOnly: d.denyOnly === true }
    case 'password_uniqueness':
      return { ...previous, count: int(String(d.count), '개수', 1, 32) }
    case 'event_matcher': {
      if ('events' in d) {
        const picked = String(d.events).split(' ').filter(Boolean)
        if (!picked.length) throw new Error('알릴 일을 하나 이상 골라 주세요.')
        return matcherFor(picked)
      }
      const config: Record<string, unknown> = {}
      for (const key of ['action', 'app', 'clientIp', 'query'] as const) {
        const value = String(d[key]).trim()
        if (value) config[key] = value
      }
      if (!Object.keys(config).length) throw new Error('조건을 하나 이상 입력해 주세요.')
      return config
    }
    case 'password':
      return { ...previous, minLength: int(String(d.minLength), '최소 길이', 8, 128), checkHibp: d.checkHibp === true, checkStrength: d.checkStrength === true }
    case 'expression':
      if (!String(d.expression).trim()) throw new Error('식을 입력해 주세요.')
      return { ...previous, expression: String(d.expression) }
  }
}

/** The one address a new notice goes to: a web address is a webhook, anything else an email. */
export function transportFor(value: string): Transport {
  const address = value.trim()
  if (/^https:\/\/\S+$/.test(address)) return { kind: 'webhook', url: address }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) return { kind: 'email', to: address }
  throw new Error('이메일 주소나 https://로 시작하는 웹훅 주소를 입력해 주세요.')
}

/** Where the form says to apply: nowhere yet, a fixed place, one app, or a notice (there or new). */
export type Target = { target: BindingTarget | 'none'; app: string; rule: string; address: string }

export const NO_TARGET: Target = { target: 'none', app: '', rule: 'new', address: '' }

export function targetProblem(to: Target): string | null {
  if (to.target === 'application' && !to.app) return '앱을 골라 주세요.'
  if (to.target === 'notification_rule' && to.rule === 'new') {
    try {
      transportFor(to.address)
    } catch (error) {
      return (error as Error).message
    }
  }
  return null
}

/** What the server is sent as `targetRef`: empty for the two places everyone passes through. */
export const targetRef = (to: Target) => (to.target === 'application' ? to.app : to.target === 'notification_rule' ? to.rule : '')

