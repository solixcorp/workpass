/** 최근 활동 as it is read: by day, with the same thing done in a row told once. */
import { formatDay, formatTime } from '@/lib/format'
import type { MyActivity } from '@/lib/me'
import { countryName, deviceName } from '@/features/security/sessions'

export type ActivityEvent = MyActivity['events'][number]
export type ActivityRow = { id: string; events: ActivityEvent[] }
export type ActivityDay = { label: string; rows: ActivityRow[] }

const METHOD_LABELS: Record<string, string> = {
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
  if (sessions) return `세션 ${sessions[1]}개`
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

const sameThing = (event: ActivityEvent) =>
  JSON.stringify([event.type, event.outcome, event.actor, event.byAdministrator, event.actorName, event.detail, event.device, event.place])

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

/** What is out of the ordinary about an event: somebody else did it, or it was not this device or place. */
export function unusual(event: ActivityEvent, here: { device?: string | null; location?: string | null }): string[] {
  return [
    event.actor === 'administrator' || event.actor === 'system' ? whoDid(event) : null,
    detailText(event.detail),
    event.device && event.device !== here.device ? deviceName(event.device) : null,
    event.place && event.place !== here.location ? placeText(event.place) : null,
  ].filter((part): part is string => Boolean(part))
}

/** "오후 4:11", or "오후 3:56 – 오후 4:11" for a run. */
export function timeSpan(events: readonly ActivityEvent[], options: { timeZone?: string } = {}): string {
  const newest = formatTime(events[0]!.at, options)
  const oldest = formatTime(events.at(-1)!.at, options)
  return newest === oldest ? newest : `${oldest} – ${newest}`
}
