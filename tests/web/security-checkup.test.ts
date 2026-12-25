import { describe, expect, test } from 'bun:test'
import {
  activityText,
  appsSummary,
  deviceConcerns,
  devicesText,
  flaggedText,
  idleDays,
  sectionStatus,
  securityEvents,
  signInState,
  sortDevices,
  unanswered,
} from '../../web/src/features/security/checkup'
import type { Device } from '../../web/src/features/security/sessions'
import { securityView } from '../../web/src/features/security/views'
import type { MyActivity } from '../../web/src/lib/me'
import type { EnrollmentView } from '../../web/src/lib/mfa'

const NOW = Date.parse('2026-12-24T12:00:00Z')
const ago = (days: number) => new Date(NOW - days * 24 * 60 * 60 * 1000).toISOString()

describe('how a section stands', () => {
  const loaded = { data: {}, error: null }
  const waiting = { data: undefined, error: null }
  const failed = { data: undefined, error: new Error('x') }
  const stale = { data: {}, error: new Error('x') }

  test('all well only once everything has arrived and nothing failed', () => {
    expect(sectionStatus(false, [loaded, loaded])).toBe('ok')
    expect(sectionStatus(false, [loaded, waiting])).toBe('loading')
    expect(sectionStatus(false, [failed, waiting])).toBe('loading')
    expect(sectionStatus(false, [loaded, failed])).toBe('unknown')
    expect(sectionStatus(false, [stale])).toBe('unknown')
  })

  test('a reason to look stands, whatever else is missing', () => {
    expect(sectionStatus(true, [loaded, waiting, failed])).toBe('attention')
  })
})

const device = (id: string, over: Partial<Device> = {}): Device => ({
  id,
  kind: 'mac',
  name: 'macOS Chrome',
  place: 'Seoul, 대한민국',
  lastAt: ago(0),
  firstSeenAt: ago(20),
  current: false,
  trusted: false,
  risk: null,
  apps: [],
  group: {} as Device['group'],
  newest: {} as Device['newest'],
  twin: false,
  ...over,
})

describe('내 기기', () => {
  const texts = (target: Device) => deviceConcerns(target, NOW).map((concern) => concern.text)

  test('a device used lately with nothing wrong needs no look', () => {
    expect(texts(device('a'))).toEqual([])
    expect(texts(device('a', { lastAt: ago(3.9) }))).toEqual([])
  })

  test('unused is counted short by the day the server may lag', () => {
    expect(idleDays(ago(0.5), NOW)).toBe(0)
    expect(idleDays(ago(5.5), NOW)).toBe(4)
    expect(texts(device('a', { lastAt: ago(4) }))).toEqual(['3일 넘게 쓰지 않았어요'])
  })

  test('a risk, or a kind nobody knows, is a reason', () => {
    expect(texts(device('a', { risk: 'risky' }))).toEqual(['위험 신호가 있었어요'])
    expect(texts(device('a', { risk: 'review' }))).toEqual(['확인이 필요한 신호가 있었어요'])
    expect(texts(device('a', { kind: 'other' }))).toEqual(['어떤 기기인지 알 수 없어요'])
  })

  test('the device in hand is only flagged for a risk, a signed out one never', () => {
    expect(texts(device('a', { current: true, kind: 'other', lastAt: ago(6) }))).toEqual([])
    expect(texts(device('a', { current: true, risk: 'risky' }))).toHaveLength(1)
    expect(texts(device('a', { group: null, risk: 'risky', kind: 'other', lastAt: ago(20) }))).toEqual([])
  })

  test('the worst stand first, and the line names the reason when there is one reason', () => {
    const list = [device('idle', { lastAt: ago(5) }), device('fine'), device('bad', { risk: 'risky' }), device('who', { kind: 'other' }), device('gone', { group: null })]
    const { flagged, rest } = sortDevices(list, NOW)
    expect(flagged.map((entry) => entry.device.id)).toEqual(['bad', 'who', 'idle'])
    expect(rest.map((entry) => entry.id)).toEqual(['fine'])
    expect(flaggedText(flagged)).toBe('확인할 기기가 3대 있어요')
    expect(flaggedText(sortDevices([list[0]!], NOW).flagged)).toBe('며칠째 쓰지 않은 기기가 1대 있어요')
    expect(flaggedText(sortDevices([list[2]!], NOW).flagged)).toBe('확인이 필요한 기기가 1대 있어요')
    expect(flaggedText(sortDevices([list[3]!], NOW).flagged)).toBe('알 수 없는 기기가 1대 있어요')
    expect(devicesText(1)).toBe('기기 1대에 로그인되어 있어요')
  })
})

type Event = MyActivity['events'][number]
const event = (id: string, over: Partial<Event> = {}): Event => ({ id, at: ago(1), type: 'authentication.risky_login_succeeded', category: 'suspicious_activity', outcome: 'success', byAdministrator: false, actor: 'self', ...over })
const activity = (events: Event[]): MyActivity => ({ logins: [], events })

describe('최근 보안 활동', () => {
  test('only the security events of the last 28 days are counted', () => {
    const recent = securityEvents(activity([event('old', { at: ago(29) }), event('new'), event('older', { at: ago(27) })]), NOW)
    expect(recent.events.map((entry) => entry.id)).toEqual(['new', 'older'])
    expect(activityText(recent)).toBe('지난 28일 동안 보안 활동 2건')
    expect(activityText(securityEvents(activity([]), NOW))).toBe('지난 28일 동안 보안 활동이 없어요')
  })

  test('a full list within the 28 days says there may be more', () => {
    const many = Array.from({ length: 50 }, (_, index) => event(`e${index}`))
    expect(activityText(securityEvents(activity(many), NOW))).toBe('지난 28일 동안 보안 활동 50건 이상')
  })

  test('something suspicious waits until it is confirmed or reported', () => {
    const one = activity([event('a', { category: 'suspicious_sign_in', outcome: 'failure' })])
    expect(unanswered(one, [], NOW).map((row) => row.id)).toEqual(['a'])
    expect(unanswered(one, ['a'], NOW)).toEqual([])
    expect(unanswered(activity([event('a', { reported: true })]), [], NOW)).toEqual([])
  })

  test('changes, what others did and what is too old do not wait for an answer', () => {
    const events = [
      event('change', { category: 'password_changed', type: 'identity.user.password_reset' }),
      event('admin', { actor: 'administrator', byAdministrator: true }),
      event('system-change', { actor: 'system', category: 'password_changed', type: 'identity.user.password_reset' }),
      event('old', { at: ago(29) }),
    ]
    expect(unanswered(activity(events), [], NOW)).toEqual([])
  })

  test('something suspicious that nobody is known to have done is asked about', () => {
    expect(unanswered(activity([event('system', { actor: 'system' })]), [], NOW).map((row) => row.id)).toEqual(['system'])
  })
})

const enrollment = (over: Partial<Pick<EnrollmentView, 'enabled' | 'mustEnroll'>> = {}): Pick<EnrollmentView, 'methods' | 'enabled' | 'mustEnroll'> => ({
  methods: [{ key: 'totp', label: '', description: '', state: 'enrolled', stateLabel: '', actions: [] }],
  enabled: true,
  mustEnroll: false,
  ...over,
})

describe('로그인 및 복구 and 연결된 앱', () => {
  test('a second factor that is off needs a look, and passkeys are only spoken of when known', () => {
    expect(signInState(enrollment(), 1).tone).toBe('ok')
    expect(signInState(enrollment({ enabled: false }), 0)).toMatchObject({ tone: 'warn', title: '비밀번호만으로 로그인돼요' })
    expect(signInState(enrollment({ enabled: false }), null)).toMatchObject({ tone: 'warn', title: '2차 인증이 꺼져 있어요' })
    expect(signInState(enrollment({ enabled: false, mustEnroll: true }), null).title).toBe('2차 인증을 설정해야 해요')
  })

  test('the apps are told as they are', () => {
    expect(appsSummary(0)).toBe('연결된 앱이 없어요')
    expect(appsSummary(3)).toBe('앱 3개가 내 계정에 연결되어 있어요')
  })

  test('the page has its own address', () => {
    expect(securityView({ view: 'checkup' })).toEqual({ view: 'checkup', id: null })
  })
})
