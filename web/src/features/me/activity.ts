/** 최근 보안 활동 as it is read: sign-ins and changes together, by day, the same thing done in a row told once. */
import { formatDay } from '@/lib/format'
import { eventLabel } from '@/lib/audit-labels'
import type { MyActivity } from '@/lib/me'
import { countryName } from '@/features/security/sessions'

export type Login = MyActivity['logins'][number]
/** Something that happened to the account. `login` when it is a device's latest sign-in. */
export type ActivityEvent = MyActivity['events'][number] & { login?: Login }
export type ActivityRow = { id: string; events: ActivityEvent[] }
export type ActivityDay = { label: string; rows: ActivityRow[] }

const METHOD_LABELS: Record<string, string> = {
  password: '비밀번호',
  totp: '인증 앱',
  hotp: '보안 토큰',
  duo: 'Duo',
  passkey: '패스키',
  email: '이메일 코드',
  sms: '문자 코드',
  backup_code: '백업 코드',
  otp: '일회용 코드',
}

/** The server sends a method id, `hotp · <token name>` or `sessions:<n>`; show it in plain Korean. */
export function detailText(detail: string | null | undefined): string | null {
  if (!detail) return null
  const sessions = detail.match(/^sessions:(\d+)$/)
  if (sessions) return `로그인 ${sessions[1]}개`
  const [method, ...rest] = detail.split(' · ')
  const label = METHOD_LABELS[method!]
  if (!label) return null
  return rest.length ? `${label} · ${rest.join(' · ')}` : label
}

/** "Goyang-si, Gyeonggi-do, KR" as "Goyang-si, 대한민국": the city and the country, as on the security page. */
export function placeText(place: string): string {
  const parts = place.split(', ')
  const country = parts.at(-1)!
  if (!/^[A-Z]{2}$/.test(country)) return place
  return parts.length > 1 ? `${parts[0]}, ${countryName(country)}` : countryName(country)
}

export const loginPlace = (login: Pick<MyActivity['logins'][number], 'location' | 'ip'>) => (login.location ? placeText(login.location) : (login.ip ?? '위치 알 수 없음'))

const PERIOD = 30 * 24 * 60 * 60 * 1000

/** Each device's latest sign-in put among the changes, newest first. The server's changes are of 30 days; so are these. */
export function recentActivity({ logins, events }: MyActivity, now = Date.now()): ActivityEvent[] {
  const signIns = logins
    .filter((login) => now - Date.parse(login.lastAt) < PERIOD)
    .map((login): ActivityEvent => ({ id: login.loginId, at: login.lastAt, type: 'login', outcome: 'success', byAdministrator: false, actor: 'self', device: login.device, place: login.location, ip: login.ip, login }))
  return [...signIns, ...events].sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
}

/** The audit labels are written for an administrator; a few say it differently to the person. */
const TITLES: Record<string, string> = {
  'identity.user.sessions_revoke.success_or_failure': '모든 기기에서 로그아웃',
  'authentication.session.location_violation': '위치가 바뀌어 로그아웃됨',
}

export const activityTitle = (event: ActivityEvent) => (event.login ? '로그인' : (TITLES[event.type] ?? eventLabel(event.type)))

const sameThing = (event: ActivityEvent) =>
  JSON.stringify([event.login?.loginId, event.type, event.outcome, event.actor, event.byAdministrator, event.actorName, event.detail, event.device, event.place])

/** The events come newest first; only neighbours of one day are put together, so the order of things is kept. */
export function activityDays(events: readonly ActivityEvent[], options: { now?: number; timeZone?: string } = {}): ActivityDay[] {
  const days: ActivityDay[] = []
  for (const event of events) {
    const label = formatDay(event.at, options)
    let day = days.at(-1)
    if (day?.label !== label) days.push((day = { label, rows: [] }))
    const last = day.rows.at(-1)
    if (last && sameThing(last.events[0]!) === sameThing(event)) last.events.push(event)
    else day.rows.push({ id: event.id, events: [event] })
  }
  return days
}

/** The first `count` rows, keeping their day headings. */
export function firstRows(days: readonly ActivityDay[], count: number): ActivityDay[] {
  const shown: ActivityDay[] = []
  let left = count
  for (const day of days) {
    if (left <= 0) break
    shown.push({ label: day.label, rows: day.rows.slice(0, left) })
    left -= day.rows.length
  }
  return shown
}

export function whoDid(event: ActivityEvent): string {
  if (event.actor === 'administrator') return event.actorName ? `관리자 ${event.actorName} 님이 함` : '관리자가 함'
  if (event.actor === 'system') return '시스템이 함'
  return event.byAdministrator ? '관리자가 함' : '내가 함'
}

/** What is worth a second line under an event: somebody else did it, how, or that it was not from this place. */
export function unusual(event: ActivityEvent, here: { location?: string | null }): string[] {
  return [
    event.actor === 'administrator' || event.actor === 'system' ? whoDid(event) : null,
    detailText(event.detail),
    event.place && event.place !== here.location ? placeText(event.place) : null,
  ].filter((part): part is string => Boolean(part))
}

/** The line of the list an address names. Any of a run's ids finds it, and its newest one stands for it. */
export const findRow = (days: readonly ActivityDay[], id: string): ActivityRow | null => days.flatMap((day) => day.rows).find((row) => row.events.some((event) => event.id === id)) ?? null

/** Sign-ins of a device seen for the first time: once, under a name no other sign-in has. The only sign-in there is says nothing. */
export function newDevices(logins: readonly Login[]): Set<string> {
  if (logins.length < 2) return new Set()
  return new Set(logins.filter((login) => login.count === 1 && logins.every((other) => other === login || other.device !== login.device)).map((login) => login.loginId))
}

export const isReported = (event: ActivityEvent) => Boolean(event.login?.reported || event.reported)

export type Mark = 'failed' | 'here' | 'new' | 'reported' | 'confirmed'

/** What is marked on an event. One's own browser is not news, and a report says more than an earlier yes. */
export function activityMarks(event: ActivityEvent, known: { fresh: ReadonlySet<string>; confirmed: ReadonlySet<string> }): Mark[] {
  const marks: Array<Mark | false | undefined> = [
    event.outcome === 'failure' && 'failed',
    event.login?.current && 'here',
    !event.login?.current && known.fresh.has(event.id) && 'new',
    isReported(event) ? 'reported' : known.confirmed.has(event.id) && 'confirmed',
  ]
  return marks.filter((mark): mark is Mark => Boolean(mark))
}

/** Only what they did themselves can be theirs or not; what an administrator or the system did is not asked about. */
export const theirOwn = (event: ActivityEvent) => !event.byAdministrator && (event.actor ?? 'self') === 'self'

/** What an event means for the person, and what to suspect if it was not them. */
export function meaning(event: ActivityEvent): string {
  const failed = event.outcome === 'failure'
  if (event.byAdministrator || event.actor === 'administrator')
    return failed ? '관리자가 내 계정에서 시도했지만 되지 않았어요. 이유를 모르겠다면 관리자에게 확인하세요.' : '관리자가 내 계정에서 한 일이에요. 이유를 모르겠다면 관리자에게 확인하세요.'
  if (event.actor === 'system')
    return failed ? '누군가 시도했지만 되지 않았어요. 모르는 일이라면 관리자에게 알려 주세요.' : '시스템이 자동으로 처리했어요. 짐작 가는 일이 없다면 관리자에게 알려 주세요.'
  if (event.login) return '내 계정에 로그인한 기록이에요. 내가 아니라면 다른 사람이 내 비밀번호나 로그인 수단을 갖고 있을 수 있어요.'
  if (event.type === 'authentication.session.location_violation') return '로그인한 곳과 다른 위치에서 접속해 로그아웃했어요. 이동한 적이 없다면 다른 사람이 내 로그인을 쓰고 있을 수 있어요.'
  if (/^mfa\..+\.(verify|step_up)$/.test(event.type))
    return failed ? '추가 인증에 실패했어요. 내가 아니라면 다른 사람이 내 비밀번호를 알고 있을 수 있어요.' : '추가 인증을 통과했어요. 내가 아니라면 다른 사람이 내 인증 수단을 갖고 있을 수 있어요.'
  if (failed) return '시도했지만 되지 않아 바뀐 것은 없어요. 내가 아니라면 다른 사람이 내 계정에 로그인해 있을 수 있어요.'
  return '내 계정의 보안에 관한 변경이에요. 내가 하지 않았다면 다른 사람이 내 계정을 쓰고 있을 수 있어요.'
}

/** Who did it, when it was not the person. */
export function actorText(event: ActivityEvent): string | null {
  if (event.byAdministrator || event.actor === 'administrator') return event.actorName ? `관리자 ${event.actorName} 님` : '관리자'
  return event.actor === 'system' ? '시스템' : null
}
