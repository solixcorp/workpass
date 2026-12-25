import { describe, expect, test } from 'bun:test'
import { activityDays, activityMarks, activityTitle, actorText, detailText, findActivity, findRow, firstRows, meaning, theirOwn, unusual, whatExactly, type ActivityEvent, type Login } from '../../web/src/features/me/activity'
import { requestState, stagedState } from '../../web/src/features/requests/request-state'

const options = { now: Date.parse('2026-12-24T09:00:00Z'), timeZone: 'UTC' }
const event = (id: string, at: string, over: Partial<ActivityEvent> = {}): ActivityEvent => ({
  id,
  at,
  type: 'password.verify',
  outcome: 'success',
  byAdministrator: false,
  actor: 'self',
  device: 'Linux Chrome',
  place: 'Seoul, KR',
  ...over,
})

describe('recent activity', () => {
  test('the same thing done in a row is one row, within its day and in order', () => {
    const days = activityDays(
      [
        event('a', '2026-12-24T08:00:00Z'),
        event('b', '2026-12-24T07:00:00Z'),
        event('c', '2026-12-24T06:00:00Z', { outcome: 'failure' }),
        event('d', '2026-12-24T05:00:00Z'),
        event('e', '2026-12-23T05:00:00Z'),
      ],
      options,
    )
    expect(days.map((day) => [day.label, day.rows.map((row) => row.events.map((item) => item.id).join(''))])).toEqual([
      ['오늘', ['ab', 'c', 'd']],
      ['어제', ['e']],
    ])
    expect(firstRows(days, 2).map((day) => day.rows.length)).toEqual([2])
    expect(firstRows(days, 4).map((day) => day.rows.length)).toEqual([3, 1])
  })

  test('what happens again after a report is a row of its own', () => {
    const rows = (...events: ActivityEvent[]) => activityDays(events, options).flatMap((day) => day.rows.map((row) => row.events.map((item) => item.id).join('')))
    const reported = event('b', '2026-12-24T07:00:00Z', { reported: true })
    expect(rows(event('a', '2026-12-24T08:00:00Z'), reported, event('c', '2026-12-24T06:00:00Z'))).toEqual(['a', 'bc'])
  })

  test('each kind reads in the words of the person, with what it was about', () => {
    const at = '2026-12-24T08:00:00Z'
    const said = (over: Partial<ActivityEvent>) => [activityTitle(event('a', at, over)), whatExactly(event('a', at, over))]
    expect(said({ category: 'password_changed', type: 'identity.user.password_change.success_or_failure' })).toEqual(['비밀번호가 변경됐어요', null])
    expect(said({ category: 'suspicious_sign_in' })).toEqual(['내 비밀번호를 사용한 의심스러운 로그인 시도', null])
    expect(said({ category: 'sign_in_step_added', type: 'authentication.passkey.registration.success_or_failure' })).toEqual(['로그인 단계가 추가됐어요', '패스키'])
    expect(said({ category: 'sign_in_step_removed', type: 'mfa.hotp.remove', detail: 'hotp · 은색' })).toEqual(['로그인 단계가 삭제됐어요', '보안 토큰 · 은색'])
    expect(said({ category: 'suspicious_activity', type: 'authentication.session.location_violation' })).toEqual(['계정에서 의심스러운 활동이 감지됐어요', '위치가 바뀌어 로그아웃됨'])
    expect(said({ category: 'suspicious_activity', type: 'some.internal.type' })[1]).toBeNull()
    expect(said({ category: 'app_access_granted', appName: '메일' })).toEqual(['메일 앱에 액세스 권한이 부여됐어요', null])
    // The step was added although the request ended badly.
    expect(said({ category: 'sign_in_step_added', type: 'mfa.totp.verify', outcome: 'failure' })).toEqual(['로그인 단계가 추가됐어요', '인증 앱'])
  })

  test('only what is out of the ordinary is said', () => {
    const here = { location: 'Seoul, KR' }
    expect(unusual(event('a', '2026-12-24T08:00:00Z'), here)).toEqual([])
    expect(unusual(event('a', '2026-12-24T08:00:00Z', { actor: 'administrator', actorName: '김', device: 'Windows Edge', detail: 'totp' }), here)).toEqual(['관리자 김 님이 함', '인증 앱'])
  })
})

describe('one activity', () => {
  const login = (loginId: string, over: Partial<Login> = {}): Login => ({ loginId, lastAt: '2026-12-24T08:00:00Z', device: 'Linux Chrome', os: 'Linux', location: null, ip: null, count: 1, reported: false, ...over })

  test('any id of a run finds the run, newest first', () => {
    const days = activityDays([event('a', '2026-12-24T08:00:00Z'), event('b', '2026-12-24T07:00:00Z')], options)
    expect(findRow(days, 'b')?.events.map((item) => item.id)).toEqual(['a', 'b'])
    expect(findRow(days, 'gone')).toBeNull()
  })

  test('a reported sign-in is found although sign-ins are not listed', () => {
    const found = findActivity({ logins: [login('phone', { reported: true, reportedAt: '2026-12-24T08:30:00Z' })], events: [event('a', '2026-12-24T08:00:00Z')] }, 'phone')
    expect(found?.map((item) => [item.id, item.reportedAt, activityTitle(item)])).toEqual([['phone', '2026-12-24T08:30:00Z', '로그인']])
    expect(findActivity({ logins: [], events: [] }, 'phone')).toBeNull()
  })

  test('only what is true is marked', () => {
    const confirmed = new Set(['a', 'r'])
    expect(activityMarks(event('a', '2026-12-24T08:00:00Z', { outcome: 'failure' }), confirmed)).toEqual(['failed', 'confirmed'])
    expect(activityMarks(event('t', '2026-12-24T08:00:00Z', { outcome: 'failure', category: 'sign_in_step_added' }), confirmed)).toEqual([])
    expect(activityMarks(event('r', '2026-12-24T08:00:00Z', { reported: true }), confirmed)).toEqual(['reported'])
    expect(activityMarks(event('z', '2026-12-24T08:00:00Z'), confirmed)).toEqual([])
  })

  test('what somebody else did is not asked about, and says who', () => {
    const admin = event('a', '2026-12-24T08:00:00Z', { actor: 'administrator', byAdministrator: true, actorName: '김' })
    const system = event('a', '2026-12-24T08:00:00Z', { actor: 'system' })
    const link = event('a', '2026-12-24T08:00:00Z', { actor: 'link' })
    const own = event('a', '2026-12-24T08:00:00Z')
    expect([admin, system, link, own].map(theirOwn)).toEqual([false, false, false, true])
    // Nobody knows who was behind something suspicious: they are asked.
    expect(theirOwn(event('a', '2026-12-24T08:00:00Z', { actor: 'system', category: 'suspicious_sign_in' }))).toBe(true)
    expect(theirOwn({ ...admin, category: 'suspicious_activity' })).toBe(false)
    expect([admin, system, link, own].map(actorText)).toEqual(['관리자 김 님', '시스템', '알림의 로그아웃 링크', null])
    expect(meaning(link)).toContain('모든 기기에서 로그아웃했어요')
    expect(meaning(admin)).toContain('관리자가')
    expect(meaning(system)).toContain('자동으로')
  })

  test('what to suspect follows from what happened', () => {
    const at = '2026-12-24T08:00:00Z'
    expect(meaning(event('a', at, { login: login('a') }))).toContain('로그인한 기록')
    expect(meaning(event('a', at, { category: 'suspicious_sign_in', actor: 'system', outcome: 'failure' }))).toContain('비밀번호를 알고')
    expect(meaning(event('a', at, { type: 'identity.user.password_change.success_or_failure', outcome: 'failure' }))).toContain('바뀐 것은 없어요')
    expect(meaning(event('a', at, { type: 'mfa.hotp.remove' }))).toContain('내가 하지 않았다면')
  })

  test('internal words stay inside', () => {
    expect(activityTitle(event('a', '2026-12-24T08:00:00Z', { type: 'identity.user.sessions_revoke.success_or_failure' }))).not.toContain('세션')
    expect(detailText('sessions:3')).toBe('로그인 3개')
  })
})

describe('what became of a request', () => {
  const request = { status: 'approved' as const, grantedExpiresAt: '2026-12-25T00:00:00Z', pendingExpiresAt: '2026-12-25T00:00:00Z', decidedAt: '2026-12-23T00:00:00Z', createdAt: '2026-12-22T00:00:00Z' }

  test('an approval whose time is over does not claim the access', () => {
    expect(requestState(request, options).label).toBe('승인됨')
    const over = requestState({ ...request, grantedExpiresAt: '2026-12-23T23:00:00Z' }, options)
    expect(over.label).toBe('기간 끝남')
    expect(over.line).toContain('끝났어요')
    expect(stagedState({ ...request, currentStage: 0, grantedExpiresAt: '2026-12-23T23:00:00Z' }, options).label).toBe('기간 끝남')
  })

  test('waiting, refused and unanswered read plainly', () => {
    expect(requestState({ ...request, status: 'pending' }, options).line).toContain('답이 없으면 닫혀요')
    expect(requestState({ ...request, status: 'denied' }, options)).toEqual({ label: '거절됨', tone: 'destructive', line: '어제 거절됐어요.' })
    expect(requestState({ ...request, status: 'lapsed' }, options).label).toBe('답 없이 닫힘')
  })
})
