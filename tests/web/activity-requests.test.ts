import { describe, expect, test } from 'bun:test'
import { activityDays, firstRows, timeSpan, unusual, type ActivityEvent } from '../../web/src/features/me/activity'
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
    expect(timeSpan(days[0]!.rows[0]!.events, options)).toBe('오전 7:00 – 오전 8:00')
  })

  test('only what differs from this device is said', () => {
    const here = { device: 'Linux Chrome', location: 'Seoul, KR' }
    expect(unusual(event('a', '2026-12-24T08:00:00Z'), here)).toEqual([])
    expect(unusual(event('a', '2026-12-24T08:00:00Z', { actor: 'administrator', actorName: '김', device: 'Windows Edge', detail: 'totp' }), here)).toEqual(['관리자 김 님이 함', '인증 앱', 'Windows Edge'])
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
