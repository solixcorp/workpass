import type { AddressSnapshot } from '../network/types'
import { EVENT_FAMILIES, eventLabel } from '../../lib/audit-labels'

export type Person = { name: string; email: string } | null

export const ORIGIN_LABELS = { person: '본인', admin: '관리자', impersonation: '관리자 대리 접속', client: '앱', system: 'WorkPass 자동', anonymous: '로그인 전', unknown: '기록 없음' } as const
export type AuditOrigin = { kind: keyof typeof ORIGIN_LABELS; id?: string; name?: string }
export type AuditClient = {
  label: string | null
  browser: string | null
  os: string | null
  kind: 'phone' | 'tablet' | 'computer' | null
  browserVersion?: string | null
  osVersion?: string | null
  inApp?: boolean | null
  userAgent?: string | null
}
export type PriorUse = { count: number; firstSeenAt: string | null; lastSeenAt: string | null }

/** The group, app, organization, place or policy an event was about. */
export type AuditResource = { kind: 'group' | 'app' | 'organization' | 'place' | 'policy'; id: string | null; name: string | null }

export const RESOURCE_KIND_LABELS: Record<AuditResource['kind'], string> = { group: '그룹', app: '앱', organization: '조직', place: '장소', policy: '정책' }

/** A UUID or a long random key: it says nothing to a reader. */
export const generatedId = (id: string) => /^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(id) || /^[A-Za-z0-9]{24,}$/.test(id)

/** Its name; for one that is gone and was not recorded, its kind and a short id. */
export function resourceText({ kind, id, name }: AuditResource): string {
  if (name) return name
  const short = id && generatedId(id) ? id.slice(0, 8) : id
  return short ? `${RESOURCE_KIND_LABELS[kind]} ${short}` : RESOURCE_KIND_LABELS[kind]
}

export type AuditEvent = {
  id: string
  occurred_at: string
  actor_user_id: string | null
  target_user_id: string | null
  actor: Person
  target: Person
  /** What it was about when that is not a person; null when it was about nothing of these kinds. */
  resource?: AuditResource | null
  event_type: string
  outcome: 'started' | 'success' | 'failure'
  request_path: string
  client_ip: string | null
  /** Where the address is, as the edge saw it when the event happened; null for older events. */
  client_geo?: { country: string | null; region: string | null; city: string | null; asn: string | null } | null
  event_context: string | null
  /** Shared by every event of one request; null for older events. */
  traceId?: string | null
  origin?: AuditOrigin | null
  client?: AuditClient | null
  network?: { place: string | null; country: string | null; asn: string | null; organisation: string | null; company: boolean | null }
  knownDevice?: { name: string; kind: 'approval' | 'trusted' | 'browser' } | null
  unusual?: { address: boolean | null; device: boolean | null }
  history?: { address: PriorUse | null; device: PriorUse | null }
  login?: { id: string; at: string; method: string | null; ip: string | null } | null
  signals?: Record<string, string | number | boolean> | null
  signalBasis?: 'request' | 'login' | null
  addressSnapshot?: { knownAt: string | null; data: Partial<AddressSnapshot> } | null
}

export function auditHeading(type: string): string {
  const name = eventLabel(type)
  return name === type ? EVENT_FAMILIES.find(({ prefix }) => type.startsWith(prefix))?.label ?? '기록된 작업' : name
}

/** Labels that end in something one does read as a sentence with 했어요; the others keep their noun. */
const DOING = /(?:로그인|로그아웃|생성|삭제|변경|수정|등록|해제|지정|추가|취소|승인|거절|발급|허용|종료|초기화|확인|신고|저장|요청|연결|전환|교체|차단|발송|전송|적용|실행|회수|복구|탈퇴|비활성화|활성화)$/

/** What an event's device is to the account. Used before is not the same as registered. */
export const KNOWN_DEVICE_LABELS = { approval: '승인 기기', trusted: '신뢰한 기기', browser: '전에 쓴 기기' } as const

/** Summarize the account and the request without claiming who was at the keyboard. */
export function auditSummary(event: AuditEvent, place: string | null): string {
  const action = auditHeading(event.event_type)
  const name = event.actor?.name
  const origin = event.origin
  const administrator = origin?.name ?? name
  const who = origin?.kind === 'system' ? 'WorkPass 자동 처리로'
    : origin?.kind === 'client' ? `${origin.name ? `앱 ${origin.name}` : '인증된 앱'}의 요청으로`
    : origin?.kind === 'anonymous' ? '로그인하지 않은 상태로'
    : origin?.kind === 'impersonation' ? `${origin.name ? `관리자 ${origin.name} 님의` : '관리자의'} 대리 접속으로`
    : origin?.kind === 'admin' ? `${administrator ? `관리자 ${administrator} 님의` : '관리자'} 계정으로`
    : name ? `${name} 님의 계정으로` : '이 요청으로'
  const via = event.client?.browser ? `${event.client.browser}에서 `
    : event.knownDevice?.name ? `‘${event.knownDevice.name}’에서 `
    : event.client?.os ? `${event.client.os} 기기에서 ` : ''
  const object = event.resource?.name ? `‘${event.resource.name}’ ` : ''
  const what = event.event_type === 'app.access_granted' && event.outcome === 'success' ? `${object}앱 접근이 처음 허용됐어요`
    : event.outcome === 'failure' ? `${object}${action}${DOING.test(action) ? '에' : ' 작업에'} 실패했어요`
    : event.outcome === 'started' ? `${object}${action} 작업을 시작했어요`
    : DOING.test(action) ? `${object}${action}했어요` : `${object}${action} 작업이 완료됐어요`
  return `${who} ${via}${what}${place ? ` · ${place}` : '.'}`
}

export type AuditPage = { events: AuditEvent[]; page?: number; total?: number; limit: number; nextCursor: string | null }

export type QueryField = { name: string; aliases: string[]; description: string; operators: string[]; examples: string[] }
export type QueryHelp = { fields: QueryField[]; examples: Array<{ title: string; query: string }> }

/** A short, readable place for an address: "서울, KR". */
export function placeOf(geo: AuditEvent['client_geo']): string | null {
  if (!geo) return null
  return [geo.city, geo.region && geo.region !== geo.city ? geo.region : null, geo.country].filter(Boolean).join(', ') || null
}

/** Everyone who did something or had something done to them in these events, by name; those deleted since have no name to pick. */
export function peopleOf(events: readonly AuditEvent[]): Array<{ id: string; name: string; email: string }> {
  const people = new Map<string, { id: string; name: string; email: string }>()
  for (const event of events) {
    if (event.actor_user_id && event.actor) people.set(event.actor_user_id, { id: event.actor_user_id, ...event.actor })
    if (event.target_user_id && event.target) people.set(event.target_user_id, { id: event.target_user_id, ...event.target })
  }
  return [...people.values()].sort((a, b) => a.name.localeCompare(b.name, 'ko'))
}

export const PEOPLE_LIMIT = 8

/** The people whose name or address holds the text. */
export const matchPeople = (people: ReadonlyArray<{ id: string; name: string; email: string }>, text: string) => {
  const wanted = text.toLowerCase()
  return people.filter((person) => person.name.toLowerCase().includes(wanted) || person.email.toLowerCase().includes(wanted)).slice(0, PEOPLE_LIMIT)
}
