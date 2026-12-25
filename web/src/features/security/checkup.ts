/** 보안 진단: what makes each of its sections need a look, and what it says in one line. */
import { activityDays, isReported, theirOwn, type ActivityEvent, type ActivityRow } from '@/features/me/activity'
import type { MyActivity } from '@/lib/me'
import type { EnrollmentView } from '@/lib/mfa'
import { protection } from './protection'
import type { Device } from './sessions'

export type CheckStatus = 'ok' | 'attention' | 'loading' | 'unknown'

/** What a section reads: a query, as far as its state goes. */
type Source = { data: unknown; error: unknown }

/**
 * A reason to look stands as soon as it is known. All well is only said once everything the section reads
 * has arrived: while some of it is on the way or could not be read, the section says that instead.
 */
export function sectionStatus(attention: boolean, sources: readonly Source[]): CheckStatus {
  if (attention) return 'attention'
  if (sources.some((source) => !source.error && source.data === undefined)) return 'loading'
  return sources.some((source) => source.error) ? 'unknown' : 'ok'
}

const DAY = 24 * 60 * 60 * 1000

/**
 * A sign-in ends after 7 days without use, so a device is never idle for long. The server notes a use at most
 * once a day: the last use may be up to a day later than what it says.
 */
export const IDLE_DAYS = 3

/** For how many whole days a signed-in device was surely not used. */
export const idleDays = (lastAt: string, now = Date.now()) => Math.max(0, Math.floor((now - Date.parse(lastAt)) / DAY) - 1)

export type Concern = { kind: 'risk' | 'unknown' | 'idle'; tone: 'danger' | 'warn'; text: string }

/** Why a device should be looked at. A signed out one can do no harm, and the one in hand is neither idle nor a stranger. */
export function deviceConcerns(device: Device, now = Date.now()): Concern[] {
  if (!device.group) return []
  const concerns: Concern[] = []
  if (device.risk) concerns.push({ kind: 'risk', tone: device.risk === 'risky' ? 'danger' : 'warn', text: device.risk === 'risky' ? '위험 신호가 있었어요' : '확인이 필요한 신호가 있었어요' })
  if (device.current) return concerns
  if (device.kind === 'other') concerns.push({ kind: 'unknown', tone: 'warn', text: '어떤 기기인지 알 수 없어요' })
  if (idleDays(device.lastAt, now) >= IDLE_DAYS) concerns.push({ kind: 'idle', tone: 'warn', text: `${idleDays(device.lastAt, now)}일 넘게 쓰지 않았어요` })
  return concerns
}

export type FlaggedDevice = { device: Device; concerns: Concern[] }

/** The signed-in devices: those to look at, the worst first, and the rest. */
export function sortDevices(devices: readonly Device[], now = Date.now()): { flagged: FlaggedDevice[]; rest: Device[] } {
  const signedIn = devices.filter((device) => device.group)
  const all = signedIn.map((device) => ({ device, concerns: deviceConcerns(device, now) }))
  const rank = ({ concerns }: FlaggedDevice) => (concerns.some((c) => c.tone === 'danger') ? 0 : concerns.some((c) => c.kind === 'risk') ? 1 : concerns.some((c) => c.kind === 'unknown') ? 2 : 3)
  return {
    flagged: all.filter((entry) => entry.concerns.length).sort((a, b) => rank(a) - rank(b)),
    rest: all.filter((entry) => !entry.concerns.length).map((entry) => entry.device),
  }
}

/** One line for the devices that need a look: the reason when it is the same for all, or else how many. */
export function flaggedText(flagged: readonly FlaggedDevice[]): string {
  const count = `${flagged.length}대`
  const only = (kind: Concern['kind']) => flagged.every((entry) => entry.concerns.every((concern) => concern.kind === kind))
  if (only('risk')) return `확인이 필요한 기기가 ${count} 있어요`
  if (only('idle')) return `며칠째 쓰지 않은 기기가 ${count} 있어요`
  if (only('unknown')) return `알 수 없는 기기가 ${count} 있어요`
  return `확인할 기기가 ${count} 있어요`
}

export const devicesText = (count: number) => (count === 1 ? '기기 1대에 로그인되어 있어요' : `기기 ${count}대에 로그인되어 있어요`)

export const ACTIVITY_DAYS = 28
/** The server sends no more events than this. */
const EVENTS_LISTED = 50

const within = (at: string, now: number) => now - Date.parse(at) < ACTIVITY_DAYS * DAY

/** The security events of the last 28 days. Sign-ins are not among them. */
export function securityEvents(activity: MyActivity, now = Date.now()) {
  const events = activity.events.filter((event) => within(event.at, now)).sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
  return { events, more: activity.events.length >= EVENTS_LISTED && events.length === activity.events.length }
}

export function activityText({ events, more }: ReturnType<typeof securityEvents>): string {
  return events.length ? `지난 ${ACTIVITY_DAYS}일 동안 보안 활동 ${events.length}건${more ? ' 이상' : ''}` : `지난 ${ACTIVITY_DAYS}일 동안 보안 활동이 없어요`
}

export const isSuspicious = ({ category }: Pick<ActivityEvent, 'category'>) => category === 'suspicious_sign_in' || category === 'suspicious_activity'

/**
 * What still waits for "was that you?": something the server calls suspicious that the person has neither
 * confirmed nor reported. Only what they are asked about, for only that can be answered. The lines are those
 * of the activity page, so each id opens the one that can be answered there.
 */
export function unanswered(activity: MyActivity, confirmed: readonly string[], now = Date.now()): ActivityRow[] {
  const known = new Set(confirmed)
  return activityDays(securityEvents(activity, now).events)
    .flatMap((day) => day.rows)
    .filter(({ events }) => {
      const event = events[0]!
      return isSuspicious(event) && theirOwn(event) && !isReported(event) && !known.has(event.id)
    })
}

export const unansweredText = (count: number) => `확인할 의심스러운 활동이 ${count}건 있어요`

/** How signing in stands, in the words of the security page's first card. `passkeys` is null when not known. */
export function signInState(view: Pick<EnrollmentView, 'methods' | 'enabled' | 'mustEnroll'>, passkeys: number | null) {
  const state = protection(view, passkeys)
  // Without knowing of passkeys, "비밀번호만으로 로그인돼요" may not be true.
  const title = !view.enabled && !view.mustEnroll && passkeys === null ? '2차 인증이 꺼져 있어요' : state.title
  return { ...state, title }
}

export const appsSummary = (count: number) => (count ? `앱 ${count}개가 내 계정에 연결되어 있어요` : '연결된 앱이 없어요')
