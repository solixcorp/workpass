import type { Notification } from '@/lib/me'

/**
 * What a notification says on screen. The server's rows are fixed texts ("새 앱을 사용할 수 있습니다" /
 * "Stripe을(를) 이제 열 수 있습니다."), so the known ones are put into words here; a text this file does not know
 * is shown as it came.
 */

/* ───────── Particles ───────── */

const PARTICLES = { 을: '를', 이: '가' } as const

/** Letters whose Korean name ends in a consonant: 엘, 엠, 엔, 알. */
const CLOSED_LETTER = /[LMNR]$/
/** 영, 일, 삼, 육, 칠, 팔 */
const CLOSED_DIGIT = /[013678]$/
/**
 * Latin endings that are written with a final consonant in Hangul: Vercel 버셀, Zoom 줌, Notion 노션, Google 구글,
 * Chrome 크롬, Slack 슬랙, HubSpot 허브스팟, Outlook 아웃룩, GitLab 깃랩, Datadog 데이터독. Most others open into a
 * vowel: Stripe 스트라이프, Zendesk 젠데스크, GitHub 깃허브, Teams 팀즈.
 */
const CLOSED_WORD = /([lmn]|ng|[^aeiou\W]le|[aeiou][lmn]e|[aeiou]ck|pp|(^|[^aeiou])[aeiou][ptkc]|ook|[ae]b|dog)$/

/** Whether the word, read aloud in Korean, ends in a consonant (받침). */
export function endsInConsonant(word: string): boolean {
  const spoken = word.normalize('NFC').replace(/[^\p{L}\p{N}]+$/u, '')
  const last = spoken.at(-1) ?? ''
  if (last >= '가' && last <= '힣') return (last.charCodeAt(0) - 0xac00) % 28 > 0
  if (/\d/.test(last)) return CLOSED_DIGIT.test(last)
  const token = spoken.match(/[A-Za-z]+$/)?.[0] ?? ''
  // An abbreviation is read letter by letter: HR 에이치알, AWS 에이더블유에스.
  if (token === token.toUpperCase()) return CLOSED_LETTER.test(token)
  return CLOSED_WORD.test(token.toLowerCase())
}

/** The word with the particle that fits it: `Slack을`, `Stripe를`. */
export function withParticle(word: string, particle: keyof typeof PARTICLES): string {
  return word + (endsInConsonant(word) ? particle : PARTICLES[particle])
}

/* ───────── Words ───────── */

export type NoticeMark = 'app' | 'request' | 'device' | 'warning' | 'password' | 'factor' | 'account' | 'phone' | 'report' | 'other'

export type NoticeWords = {
  /** One clear sentence. */
  title: string
  /** At most one quiet line under it. */
  detail: string | null
  mark: NoticeMark
  /** The app it is about, by name. */
  app: string | null
  /** Someone else may be at the account: it should be looked at. */
  attention: boolean
}

const TELL = '관리자에게 알려 주세요.'

/** The server's titles that carry no name, in the screen's words. */
const KNOWN: Record<string, Pick<NoticeWords, 'title' | 'mark'> & { detail?: string; attention?: true }> = {
  '허용되지 않은 위치에서 로그인이 시도되었습니다': { title: '허용되지 않은 위치에서 로그인을 시도했어요', detail: '로그인 활동을 확인해 주세요.', mark: 'warning', attention: true },
  '비밀번호 로그인 시도가 여러 번 있었어요': { title: '비밀번호 로그인 시도가 여러 번 있었어요', detail: '당분간 인증 앱 코드도 입력해야 해요. 직접 한 게 아니라면 비밀번호를 바꿔 주세요.', mark: 'warning', attention: true },
  '보안 토큰 코드가 여러 번 틀렸어요': { title: '보안 토큰 코드가 여러 번 틀렸어요', detail: '잠시 보안 토큰을 쓸 수 없어요. 직접 한 게 아니라면 비밀번호를 바꿔 주세요.', mark: 'warning', attention: true },
  '비밀번호가 변경되었습니다': { title: '비밀번호가 바뀌었어요', detail: `직접 바꾼 게 아니라면 ${TELL}`, mark: 'password', attention: true },
  '2차 인증 수단이 삭제되었습니다': { title: '2차 인증 수단이 삭제됐어요', detail: `직접 지운 게 아니라면 ${TELL}`, mark: 'factor', attention: true },
  '2차 인증 수단이 등록되었습니다': { title: '2차 인증 수단이 추가됐어요', detail: `직접 추가한 게 아니라면 ${TELL}`, mark: 'factor' },
  '관리자가 내 계정으로 로그인했어요': { title: '관리자가 내 계정으로 로그인했어요', detail: `모르는 일이라면 ${TELL}`, mark: 'account', attention: true },
  '계정이 잠겼습니다': { title: '계정이 잠겼어요', mark: 'account', attention: true },
  '계정 잠금이 해제되었습니다': { title: '계정 잠금이 풀렸어요', mark: 'account' },
  '계정이 비활성화되었습니다': { title: '계정이 비활성화됐어요', mark: 'account', attention: true },
  '계정이 활성화되었습니다': { title: '계정이 다시 활성화됐어요', mark: 'account' },
  '계정 역할이 변경되었습니다': { title: '계정 역할이 바뀌었어요', mark: 'account' },
  '모든 세션이 해제되었습니다': { title: '모든 기기에서 로그아웃됐어요', mark: 'device' },
  '세션이 해제되었습니다': { title: '기기 한 대에서 로그아웃됐어요', mark: 'device' },
  '앱에서 로그아웃되었습니다': { title: '앱에서 로그아웃됐어요', mark: 'device' },
  '신뢰 기기가 해제되었습니다': { title: '신뢰하는 기기가 해제됐어요', mark: 'device' },
  '신뢰 기기가 등록되었습니다': { title: '신뢰하는 기기가 추가됐어요', detail: `직접 추가한 게 아니라면 ${TELL}`, mark: 'device' },
  '휴대폰 번호를 확인했습니다': { title: '휴대폰 번호를 확인했어요', detail: '이제 이 번호로 인증 코드를 받을 수 있어요.', mark: 'phone' },
  '신고를 확인했습니다': { title: '신고한 활동을 관리자가 확인했어요', mark: 'report' },
}

/** Titles of risky sign-ins from before the server wrote them in the screen's words. */
const RISKY: Record<string, string> = {
  '봇으로 의심되는 로그인 시도를 차단했습니다': '봇으로 보이는 로그인을 막았어요',
  '봇으로 의심되는 로그인 시도를 감지했습니다': '봇으로 보이는 로그인이 있었어요',
  '위험한 네트워크의 로그인 시도를 차단했습니다': '위험한 네트워크에서 온 로그인을 막았어요',
  '위험한 네트워크의 로그인 시도를 감지했습니다': '위험한 네트워크에서 로그인했어요',
}

const UNKNOWN = '알 수 없음'
const words = (title: string, detail: string | null | undefined, mark: NoticeMark, extra: Partial<NoticeWords> = {}): NoticeWords => ({
  title,
  detail: detail?.trim() || null,
  mark,
  app: null,
  attention: false,
  ...extra,
})

/** `KR` → 대한민국; anything else as it is. */
function country(code: string): string | null {
  if (code === '위치 알 수 없음' || code === UNKNOWN || code === 'XX') return null
  if (!/^[A-Z]{2}$/.test(code)) return code
  try {
    return new Intl.DisplayNames(['ko'], { type: 'region' }).of(code) ?? code
  } catch {
    return code
  }
}

const device = (label: string) => label.replace(/Mac OS X|MacOS/, 'macOS').replace(/(macOS|Windows|Linux|Android|iOS|알 수 없는 기기), /, '$1 ')
const line = (...parts: Array<string | null>) => parts.filter((part) => part && part !== UNKNOWN).join(' · ')

/**
 * Where a risky sign-in came from: "place · device" out of "place · ip · device에서 cause 로그인을 막았어요.".
 * The IP may carry its network's name, and the device may have a " · " or a "에서" of its own.
 */
function riskyFrom(body: string): string | null {
  const from = body.match(/^(.+?) · .+? · (.+)에서 .*로그인[을이] \S+$/)
  return from ? line(from[1]!, ...device(from[2]!).split(' · ')) : null
}

/** The name of the app an "app_assigned" notice is about. */
export function assignedApp(notice: Pick<Notification, 'kind' | 'body'>): string | null {
  return notice.kind === 'app_assigned' ? (notice.body.match(/^(.+)을\(를\) 이제 열 수 있습니다\.$/)?.[1] ?? null) : null
}

export function noticeWords(notice: Pick<Notification, 'kind' | 'title' | 'body'>): NoticeWords {
  const { kind, title, body } = notice
  const assigned = assignedApp(notice)
  if (assigned) return words(`${withParticle(assigned, '을')} 쓸 수 있어요`, null, 'app', { app: assigned })

  if (kind === 'access_request') {
    const asked = title === '새 접근 요청' ? body.match(/^(.+) 접근을 요청했습니다\.$/)?.[1] : undefined
    if (asked) return words(`${asked} 접근 요청이 왔어요`, null, 'request', { app: asked })
    // "Figma" or "Figma · 검토자의 메모"
    const at = body.indexOf(' · ')
    const app = at < 0 ? body : body.slice(0, at)
    const note = at < 0 ? null : body.slice(at + 3)
    if (app && title === '접근 요청이 승인되었습니다') return words(`${app} 접근 요청이 승인됐어요`, note, 'request', { app })
    if (app && title === '접근 요청이 거절되었습니다') return words(`${app} 접근 요청이 거절됐어요`, note, 'request', { app })
    if (app && title === '접근 권한이 회수되었습니다') return words(`${body} 접근 권한이 회수됐어요`, null, 'request', { app: body })
  }

  if (kind === 'app_request') {
    const app = title.match(/^앱 접근 요청: (.+)$/)?.[1] ?? null
    const from = body.match(/^(.+?)\([^()\s]+@[^()\s]+\): ([\s\S]+)$/)
    if (from) return words(`${from[1]}님이 ${app ? withParticle(app, '을') : '앱을'} 요청했어요`, from[2], 'request', { app })
  }

  // An app waits for its number to be tapped on an approval device. It is over in five minutes, so it stands with what needs a look.
  if (kind === 'sign_in_request') {
    const app = title.match(/^(.+) 로그인 승인 요청$/)?.[1]
    if (app) return words(`${withParticle(app, '이')} 로그인 승인을 요청했어요`, '5분 안에 승인 기기에서 앱 화면과 같은 숫자를 누르세요. 내가 시작하지 않았다면 거절하세요.', 'request', { app, attention: true })
    return words(title, body, 'request', { attention: true })
  }

  if (kind === 'suspicious_report') {
    const from = body.match(/^(.+?)\([^()\s]+@[^()\s]+\)님이 로그인을 의심스럽다고 신고했습니다\.\s*([\s\S]*)$/)
    if (from) return words(`${from[1]}님이 의심스러운 로그인을 신고했어요`, from[2], 'report', { attention: true })
  }

  if (kind === 'security_new_device' && title === '새 기기에서 로그인했습니다') {
    const at = body.lastIndexOf(' · ')
    const detail = at < 0 ? body : line(device(body.slice(0, at)), country(body.slice(at + 3)))
    return words('새 기기에서 로그인했어요', detail, 'device', { attention: true })
  }

  // By kind, so that a title added later is still a warning.
  if (kind === 'risky_login_blocked' || kind === 'risky_login_succeeded') {
    return words(RISKY[title] ?? title, riskyFrom(body) ?? (body === title ? null : body), 'warning', { attention: true })
  }

  const known = KNOWN[title]
  if (known) return words(known.title, known.detail, known.mark, { attention: known.attention ?? false })
  return words(title, body, kind === 'access_request' || kind === 'app_request' ? 'request' : 'other')
}

/* ───────── Time ───────── */

const MINUTE = 60_000
const HOUR = 60 * MINUTE

const clock = new Intl.DateTimeFormat('ko-KR', { hour: 'numeric', minute: '2-digit' })
const weekday = new Intl.DateTimeFormat('ko-KR', { weekday: 'long' })
const monthDay = new Intl.DateTimeFormat('ko-KR', { month: 'long', day: 'numeric' })
const yearMonthDay = new Intl.DateTimeFormat('ko-KR', { year: 'numeric', month: 'numeric', day: 'numeric' })
const exact = new Intl.DateTimeFormat('ko-KR', { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long', hour: 'numeric', minute: '2-digit' })

export type DaySection = 'today' | 'yesterday' | 'week' | 'earlier'
export const DAY_LABELS: Record<DaySection, string> = { today: '오늘', yesterday: '어제', week: '이번 주', earlier: '이전' }

const midnight = (date: Date, offset = 0) => new Date(date.getFullYear(), date.getMonth(), date.getDate() + offset).getTime()

/** The local calendar day a time falls on. The week starts on Monday. */
export function daySection(iso: string, now: number): DaySection {
  const at = Date.parse(iso)
  const today = new Date(now)
  if (at >= midnight(today)) return 'today'
  if (at >= midnight(today, -1)) return 'yesterday'
  if (at >= midnight(today, -((today.getDay() + 6) % 7))) return 'week'
  return 'earlier'
}

/** "방금", "12분 전", "오후 3:20", "어제 오후 3:20", "월요일", "12월 3일". Under a 어제 heading the day is left out. */
export function noticeTime(iso: string, now: number, underHeading = false): string {
  const at = Date.parse(iso)
  if (Number.isNaN(at)) return ''
  const ago = now - at
  if (ago < MINUTE) return '방금'
  if (ago < HOUR) return `${Math.floor(ago / MINUTE)}분 전`
  const date = new Date(at)
  const day = daySection(iso, now)
  if (day === 'today' || (day === 'yesterday' && underHeading)) return clock.format(date)
  if (day === 'yesterday') return `어제 ${clock.format(date)}`
  if (day === 'week') return weekday.format(date)
  return date.getFullYear() === new Date(now).getFullYear() ? monthDay.format(date) : yearMonthDay.format(date)
}

/** The whole date and time, for the tooltip, screen readers and confirmations. */
export function exactTime(iso: string): string {
  const at = Date.parse(iso)
  return Number.isNaN(at) ? '' : exact.format(at)
}

/* ───────── Grouping ───────── */

/** App notices this close to each other were handed out together. */
const TOGETHER = HOUR

/** From this many on, new apps are told as one; one or two are named, each in its own sentence. */
const MANY = 3

const sameDay = (a: string, b: string) => midnight(new Date(a)) === midnight(new Date(b))
/** `next` is the older of the two: the lists come newest first. */
const together = (previous: Notification, next: Notification) =>
  Date.parse(previous.createdAt) - Date.parse(next.createdAt) <= TOGETHER && sameDay(previous.createdAt, next.createdAt)

/** One line of the panel: a notice, or several that belong together. */
export type NoticeEntry = NoticeWords & {
  /** The oldest notice's id: it stays when newer ones join. */
  id: string
  createdAt: string
  link: string | null
  notices: Notification[]
  unread: string[]
  /** Several apps in one entry, newest first, each once. Null for anything else. */
  apps: string[] | null
}

function toEntries(notices: Notification[]): NoticeEntry[] {
  const newest = notices[0]!
  const base = {
    ...noticeWords(newest),
    id: notices.at(-1)!.id,
    createdAt: newest.createdAt,
    link: newest.link,
    notices,
    unread: notices.filter((notice) => !notice.readAt).map((notice) => notice.id),
    apps: null,
  }
  if (base.mark !== 'app') return [notices.length > 1 ? { ...base, detail: line(`${notices.length}번`, base.detail) } : base]
  const apps = [...new Set(notices.map(assignedApp))].filter((name) => name !== null)
  if (apps.length >= MANY) return [{ ...base, title: `앱 ${apps.length}개를 새로 쓸 수 있어요`, app: null, apps }]
  return apps.length === 1 ? [base] : apps.flatMap((name) => toEntries(notices.filter((notice) => assignedApp(notice) === name)))
}

/**
 * The panel's entries, newest first. New apps of about the same time become one, and so does a security notice
 * that repeats word for word on the same day (someone trying again and again).
 */
export function groupNotices(notices: readonly Notification[]): NoticeEntry[] {
  const groups: Notification[][] = []
  let apps: Notification[] | null = null
  const repeats = new Map<string, Notification[]>()
  for (const notice of notices) {
    if (assignedApp(notice)) {
      if (apps && together(apps.at(-1)!, notice)) apps.push(notice)
      else groups.push((apps = [notice]))
      continue
    }
    const { mark } = noticeWords(notice)
    const key = mark === 'request' || mark === 'other' ? null : [notice.title, notice.body, midnight(new Date(notice.createdAt))].join('\n')
    const same = key ? repeats.get(key) : undefined
    if (same) same.push(notice)
    else {
      const group = [notice]
      groups.push(group)
      if (key) repeats.set(key, group)
    }
  }
  return groups.flatMap(toEntries)
}

/** The panel's sections: unread warnings first, wherever they are in time, then the days. Empty ones are left out. */
export function panelSections(entries: readonly NoticeEntry[], now: number): Array<{ id: DaySection | 'attention'; label: string; entries: NoticeEntry[] }> {
  const waiting = entries.filter((entry) => entry.attention && entry.unread.length > 0)
  const rest = entries.filter((entry) => !waiting.includes(entry))
  const days = (Object.keys(DAY_LABELS) as DaySection[]).map((id) => ({ id, label: DAY_LABELS[id], entries: rest.filter((entry) => daySection(entry.createdAt, now) === id) }))
  return [{ id: 'attention' as const, label: '확인이 필요해요', entries: waiting }, ...days].filter((section) => section.entries.length > 0)
}

/** The page's list: by day, and within a day every notice for itself, only runs of new apps stand together. */
export function pageDays<T extends Notification>(notices: readonly T[], now: number): Array<{ id: DaySection; label: string; blocks: Array<{ id: string; apps: boolean; notices: T[] }> }> {
  const days: ReturnType<typeof pageDays<T>> = []
  for (const notice of notices) {
    const id = daySection(notice.createdAt, now)
    let day = days.find((entry) => entry.id === id)
    if (!day) days.push((day = { id, label: DAY_LABELS[id], blocks: [] }))
    const apps = assignedApp(notice) !== null
    const last = day.blocks.at(-1)
    if (apps && last?.apps && together(last.notices.at(-1)!, notice)) last.notices.push(notice)
    else day.blocks.push({ id: notice.id, apps, notices: [notice] })
  }
  for (const day of days) {
    day.blocks = day.blocks.flatMap((block) => (block.apps && block.notices.length < MANY ? block.notices.map((notice) => ({ id: notice.id, apps: false, notices: [notice] })) : [block]))
  }
  return days
}
