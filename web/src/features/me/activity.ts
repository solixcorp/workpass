/** 최근 보안 활동 as it is read: what changed on the account and what looked wrong, by day, the same thing in a row told once. */
import { formatDay } from '@/lib/format'
import { eventLabel } from '@/lib/audit-labels'
import type { MyActivity } from '@/lib/me'
import { countryName } from '@/features/security/sessions'

export type Login = MyActivity['logins'][number]
/** Something that happened to the account. `login` when it is a sign-in: those are not listed, but can be reported. */
export type ActivityEvent = MyActivity['events'][number] & { login?: Login }
export type ActivityRow = { id: string; events: ActivityEvent[] }
export type ActivityDay = { label: string; rows: ActivityRow[] }

const METHOD_LABELS: Record<string, string> = {
  password: '비밀번호',
  totp: '인증 앱',
  push: '휴대폰 승인',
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

/** "Suwon-si, Gyeonggi-do, KR" as "Suwon-si, 대한민국": the city and the country, as on the security page. */
export function placeText(place: string): string {
  const parts = place.split(', ')
  const country = parts.at(-1)!
  if (!/^[A-Z]{2}$/.test(country)) return place
  return parts.length > 1 ? `${parts[0]}, ${countryName(country)}` : countryName(country)
}

export const loginPlace = (login: Pick<MyActivity['logins'][number], 'location' | 'ip'>) => (login.location ? placeText(login.location) : (login.ip ?? '위치 알 수 없음'))

/** A device's sign-in, for the page a report of it leads to. */
export const signInOf = (login: Login): ActivityEvent => ({ id: login.loginId, at: login.lastAt, type: 'login', category: null, appName: null, outcome: 'success', byAdministrator: false, actor: 'self', device: login.device, place: login.location, ip: login.ip, reported: login.reported, reportedAt: login.reportedAt, login })

/** The audit labels are written for an administrator; a few say it differently to the person. */
const TITLES: Record<string, string> = {
  'identity.user.sessions_revoke.success_or_failure': '모든 기기에서 로그아웃',
  'authentication.session.location_violation': '위치가 바뀌어 로그아웃됨',
  'authentication.session.location_drift.observe': '로그인한 곳과 다른 위치에서 접속',
  'authentication.location.observe': '회사가 정한 장소 밖에서 로그인',
  'authentication.risky_login_succeeded': '위험 신호가 있는 로그인',
  'authentication.code_locked': '인증 코드를 여러 번 틀림',
  'authentication.opaque.throttled': '비밀번호를 여러 번 시도함',
}

const typeTitle = (type: string) => TITLES[type] ?? eventLabel(type)

export function activityTitle(event: ActivityEvent): string {
  if (event.login) return '로그인'
  if (event.category === 'suspicious_sign_in') return '내 비밀번호를 사용한 의심스러운 로그인 시도'
  if (event.category === 'suspicious_activity') return '계정에서 의심스러운 활동이 감지됐어요'
  if (event.category === 'password_changed') return '비밀번호가 변경됐어요'
  if (event.category === 'sign_in_step_added') return '로그인 단계가 추가됐어요'
  if (event.category === 'sign_in_step_removed') return '로그인 단계가 삭제됐어요'
  if (event.category === 'app_access_granted') return event.appName ? `${event.appName} 앱에 액세스 권한이 부여됐어요` : '앱에 액세스 권한이 부여됐어요'
  return typeTitle(event.type)
}

const STEP_TYPES: ReadonlyArray<[prefix: string, label: string]> = [
  ['authentication.passkey.', '패스키'],
  ['mfa.push.', '승인 기기'],
  ['mfa.hotp.', '보안 토큰'],
  ['mfa.totp.', '인증 앱'],
  ['mfa.otp.', '일회용 코드'],
  ['mfa.backup_code.', '백업 코드'],
  ['mfa.two_factor.', '인증 앱과 일회용 코드'],
  ['mfa.admin_reset', '2차 인증 전체'],
  ['identity.user.phone', '휴대폰'],
]

/** Which step of the sign-in, or what looked wrong; null where the title says it all. */
export function whatExactly(event: ActivityEvent): string | null {
  if (event.category === 'sign_in_step_added' || event.category === 'sign_in_step_removed') return detailText(event.detail) ?? STEP_TYPES.find(([prefix]) => event.type.startsWith(prefix))?.[1] ?? null
  if (event.category === 'suspicious_activity') {
    const title = typeTitle(event.type)
    // A type without words of its own is not for the person to read.
    if (title !== event.type) return title
  }
  return detailText(event.detail)
}

const sameThing = (event: ActivityEvent) =>
  JSON.stringify([event.category, event.appName, event.type, event.outcome, event.actor, event.byAdministrator, event.actorName, event.detail, event.device, event.place])

/**
 * The events come newest first; only neighbours of one day are put together, so the order of things is kept.
 * One that was reported leads its row: what happened again after the report is a new question.
 */
export function activityDays(events: readonly ActivityEvent[], options: { now?: number; timeZone?: string } = {}): ActivityDay[] {
  const days: ActivityDay[] = []
  for (const event of events) {
    const label = formatDay(event.at, options)
    let day = days.at(-1)
    if (day?.label !== label) days.push((day = { label, rows: [] }))
    const last = day.rows.at(-1)
    if (last && sameThing(last.events[0]!) === sameThing(event) && (!isReported(event) || isReported(last.events[0]!))) last.events.push(event)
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
  if (event.actor === 'link') return '알림의 로그아웃 링크로 함'
  return event.byAdministrator ? '관리자가 함' : '내가 함'
}

/** What is worth a second line under an event: somebody else did it, how, or that it was not from this place. */
export function unusual(event: ActivityEvent, here: { location?: string | null }): string[] {
  return [
    theirOwn(event) ? null : whoDid(event),
    whatExactly(event),
    // Where a stranger may have been is told also when it is near.
    event.place && (isSuspicious(event) || event.place !== here.location) ? placeText(event.place) : null,
  ].filter((part): part is string => Boolean(part))
}

/** The line of the list an address names. Any of a run's ids finds it, and its newest one stands for it. */
export const findRow = (days: readonly ActivityDay[], id: string): ActivityRow | null => days.flatMap((day) => day.rows).find((row) => row.events.some((event) => event.id === id)) ?? null

/** The activity an address names: a line of the list with all of its run, or a device's sign-in. */
export function findActivity({ logins, events }: MyActivity, id: string): ActivityEvent[] | null {
  const login = logins.find((entry) => entry.loginId === id)
  return findRow(activityDays(events), id)?.events ?? (login ? [signInOf(login)] : null)
}

export const isReported = (event: ActivityEvent) => Boolean(event.login?.reported || event.reported)

export type Mark = 'failed' | 'reported' | 'confirmed'

/** The server puts something that changed the account in a kind of its own also when the request ended badly. */
const failed = (event: ActivityEvent) => event.outcome === 'failure' && (!event.category || event.category === 'suspicious_sign_in')

/** What is marked on an event. A report says more than an earlier yes. */
export function activityMarks(event: ActivityEvent, confirmed: ReadonlySet<string>): Mark[] {
  const marks: Array<Mark | false> = [failed(event) && 'failed', isReported(event) ? 'reported' : confirmed.has(event.id) && 'confirmed']
  return marks.filter((mark): mark is Mark => Boolean(mark))
}

const isSuspicious = ({ category }: ActivityEvent) => category === 'suspicious_sign_in' || category === 'suspicious_activity'

/**
 * Only what they did themselves can be theirs or not; what an administrator or the system did is not asked about.
 * Of something suspicious nobody knows who it was, so that is asked too.
 */
export const theirOwn = (event: ActivityEvent) => !event.byAdministrator && event.actor !== 'administrator' && ((event.actor ?? 'self') === 'self' || isSuspicious(event))

/** What an event means for the person, and what to suspect if it was not them. */
export function meaning(event: ActivityEvent): string {
  if (event.byAdministrator || event.actor === 'administrator')
    return failed(event) ? '관리자가 내 계정에서 시도했지만 되지 않았어요. 이유를 모르겠다면 관리자에게 확인하세요.' : '관리자가 내 계정에서 한 일이에요. 이유를 모르겠다면 관리자에게 확인하세요.'
  if (event.actor === 'system' && !isSuspicious(event))
    return failed(event) ? '누군가 시도했지만 되지 않았어요. 모르는 일이라면 관리자에게 알려 주세요.' : '시스템이 자동으로 처리했어요. 짐작 가는 일이 없다면 관리자에게 알려 주세요.'
  if (event.actor === 'link')
    return failed(event) ? '위험한 로그인 알림의 링크를 눌렀지만 로그아웃하지 못했어요. 보안에서 다시 로그아웃하세요.' : '위험한 로그인 알림의 링크를 눌러 모든 기기에서 로그아웃했어요. 본인이 아닌 로그인이 있었다면 비밀번호도 바꾸세요.'
  if (event.login) return '내 계정에 로그인한 기록이에요. 내가 아니라면 다른 사람이 내 비밀번호나 로그인 수단을 갖고 있을 수 있어요.'
  if (event.category === 'suspicious_sign_in') return '누군가 내 비밀번호로 로그인하려고 했는데 평소와 달랐어요. 내가 아니라면 다른 사람이 내 비밀번호를 알고 있을 수 있어요.'
  if (event.type === 'authentication.session.location_violation') return '로그인한 곳과 다른 위치에서 접속해 로그아웃했어요. 이동한 적이 없다면 다른 사람이 내 로그인을 쓰고 있을 수 있어요.'
  if (event.type === 'authentication.risky_login_succeeded') return '위험 신호가 있었는데 로그인됐어요. 내가 아니라면 다른 사람이 내 비밀번호나 로그인 단계를 갖고 있을 수 있어요.'
  if (event.type === 'authentication.code_locked' || event.type === 'authentication.opaque.throttled') return '로그인하려는 시도가 짧은 시간에 여러 번 있었어요. 내가 아니라면 다른 사람이 들어오려고 했을 수 있어요.'
  if (event.category === 'suspicious_activity') return '평소와 다른 활동이 있었어요. 짐작 가는 일이 없다면 다른 사람이 내 계정을 쓰고 있을 수 있어요.'
  if (failed(event)) return '시도했지만 되지 않아 바뀐 것은 없어요. 내가 아니라면 다른 사람이 내 계정에 로그인해 있을 수 있어요.'
  if (event.category === 'password_changed') return '로그인할 때 쓰는 비밀번호가 바뀌었어요. 내가 바꾸지 않았다면 다른 사람이 내 계정을 쓰고 있을 수 있어요.'
  if (event.category === 'sign_in_step_added') return '로그인할 때 본인인지 확인하는 방법이 늘었어요. 내가 추가하지 않았다면 다른 사람이 이 방법으로 들어올 수 있어요.'
  if (event.category === 'sign_in_step_removed') return '로그인할 때 본인인지 확인하는 방법이 줄었어요. 내가 삭제하지 않았다면 다른 사람이 내 계정을 쓰고 있을 수 있어요.'
  if (event.category === 'app_access_granted') return '이 앱이 내 계정으로 로그인하고 정보를 보도록 처음 허용했어요. 내가 허용하지 않았다면 다른 사람이 내 계정을 쓰고 있을 수 있어요.'
  return '내 계정의 보안에 관한 변경이에요. 내가 하지 않았다면 다른 사람이 내 계정을 쓰고 있을 수 있어요.'
}

/** Who did it, when it was not the person. */
export function actorText(event: ActivityEvent): string | null {
  if (event.byAdministrator || event.actor === 'administrator') return event.actorName ? `관리자 ${event.actorName} 님` : '관리자'
  return event.actor === 'system' ? '시스템' : event.actor === 'link' ? '알림의 로그아웃 링크' : null
}
