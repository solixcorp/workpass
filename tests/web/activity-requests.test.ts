import { describe, expect, test } from 'bun:test'
import { activityDays, activityMarks, activityTitle, actorText, detailText, findRow, firstRows, meaning, newDevices, recentActivity, theirOwn, unusual, type ActivityEvent, type Login } from '../../web/src/features/me/activity'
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

  test('sign-ins of the period stand among the changes, one row for each device', () => {
    const login = (loginId: string, lastAt: string) => ({ loginId, lastAt, device: 'Linux Chrome', os: 'Linux', location: 'Seoul, KR', ip: null, count: 2, reported: false })
    const all = recentActivity({ logins: [login('new', '2026-12-24T08:00:00Z'), login('next', '2026-12-24T07:59:00Z'), login('old', '2026-11-01T00:00:00Z')], events: [event('a', '2026-12-24T08:30:00Z'), event('b', '2026-12-24T06:00:00Z')] }, options.now)
    expect(all.map((item) => item.id)).toEqual(['a', 'new', 'next', 'b'])
    expect(activityDays(all, options)[0]!.rows).toHaveLength(4)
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

  test('a device is new when it signed in once and no other has its name', () => {
    expect([...newDevices([login('only')])]).toEqual([])
    expect([...newDevices([login('phone', { device: 'iOS Safari' }), login('twice', { device: 'Windows Edge', count: 2 }), login('one'), login('other')])]).toEqual(['phone'])
  })

  test('only what is true is marked', () => {
    const known = { fresh: new Set(['a', 'here']), confirmed: new Set(['a', 'r']) }
    expect(activityMarks(event('a', '2026-12-24T08:00:00Z', { outcome: 'failure' }), known)).toEqual(['failed', 'new', 'confirmed'])
    expect(activityMarks(event('here', '2026-12-24T08:00:00Z', { login: login('here', { current: true }) }), known)).toEqual(['here'])
    expect(activityMarks(event('r', '2026-12-24T08:00:00Z', { login: login('r', { reported: true }) }), known)).toEqual(['reported'])
    expect(activityMarks(event('z', '2026-12-24T08:00:00Z'), known)).toEqual([])
  })

  test('what somebody else did is not asked about, and says who', () => {
    const admin = event('a', '2026-12-24T08:00:00Z', { actor: 'administrator', byAdministrator: true, actorName: '김' })
    const system = event('a', '2026-12-24T08:00:00Z', { actor: 'system' })
    const own = event('a', '2026-12-24T08:00:00Z')
    expect([admin, system, own].map(theirOwn)).toEqual([false, false, true])
    expect([admin, system, own].map(actorText)).toEqual(['관리자 김 님', '시스템', null])
    expect(meaning(admin)).toContain('관리자가')
    expect(meaning(system)).toContain('자동으로')
  })

  test('what to suspect follows from what happened', () => {
    const at = '2026-12-24T08:00:00Z'
    expect(meaning(event('a', at, { login: login('a') }))).toContain('로그인한 기록')
    expect(meaning(event('a', at, { type: 'mfa.totp.verify', outcome: 'failure' }))).toContain('비밀번호를 알고')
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
