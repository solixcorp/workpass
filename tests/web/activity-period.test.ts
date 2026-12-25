import { describe, expect, test } from 'bun:test'
import { activitySearch, addDays, lastDays, periodInstants, periodLabel, periodOf, periodPhrase, periodProblem, startOfDay } from '../../web/src/features/me/activity-period'

const inZone = (name: string, run: () => void) => {
  const before = process.env.TZ
  process.env.TZ = name
  try {
    run()
  } finally {
    if (before === undefined) delete process.env.TZ
    else process.env.TZ = before
  }
}
const inSeoul = (run: () => void) => () => inZone('Asia/Seoul', run)

// 09:00 in Seoul, still the 23rd in New York.
const now = () => new Date('2026-12-24T00:00:00Z')

describe('the days of a period', () => {
  test('are those of the person’s own clock, the last one whole', inSeoul(() => {
    expect(periodInstants({ from: '2026-12-24', to: '2026-12-24' })).toEqual({ from: '2026-12-23T15:00:00.000Z', to: '2026-12-24T15:00:00.000Z' })
    inZone('America/New_York', () => {
      expect(periodInstants({ from: '2026-12-24', to: '2026-12-24' })).toEqual({ from: '2026-12-24T05:00:00.000Z', to: '2026-12-25T05:00:00.000Z' })
      expect(lastDays(1, now())).toEqual({ from: '2026-12-23', to: '2026-12-23' })
      // The clock goes forward on this day: it has 23 hours.
      expect(periodInstants({ from: '2026-03-08', to: '2026-03-08' })).toEqual({ from: '2026-03-08T05:00:00.000Z', to: '2026-03-09T04:00:00.000Z' })
    })
    expect(lastDays(1, now())).toEqual({ from: '2026-12-24', to: '2026-12-24' })
  }))

  test('go over the end of a month, a year and a February', inSeoul(() => {
    expect(addDays('2026-01-31', 1)).toBe('2026-02-01')
    expect(addDays('2026-12-31', 1)).toBe('2027-01-01')
    expect(addDays('2028-02-28', 1)).toBe('2028-02-29')
    expect(lastDays(7, new Date(2026, 2, 3))).toEqual({ from: '2026-02-25', to: '2026-03-03' })
    expect(startOfDay('2026-02-30')).toBeNull()
  }))
})

describe('what is wrong with a period', () => {
  const problem = (from: string, to: string) => periodProblem({ from, to }, now())
  test('is said once, and nothing when it is right', inSeoul(() => {
    expect(problem('2026-12-01', '2026-12-24')).toBeNull()
    expect(problem('', '')).toBe('시작일을 고르세요.')
    expect(problem('2026-12-10', '2026-12-01')).toContain('빨라요')
    expect(problem('2026-12-25', '2026-12-25')).toContain('오늘까지만')
    expect(problem('2025-12-24', '2026-12-24')).toBeNull()
    expect(problem('2025-12-23', '2026-12-24')).toContain('1년까지')
  }))

  test('the longest one stays within what the server takes', inSeoul(() => {
    const { from, to } = periodInstants({ from: '2025-12-24', to: '2026-12-24' })
    expect((Date.parse(to) - Date.parse(from)) / 86_400_000).toBeLessThanOrEqual(367)
  }))
})

describe('the address', () => {
  test('keeps a right period and drops a wrong one', inSeoul(() => {
    expect(periodOf({ from: '2026-12-01', to: '2026-12-24' }, now())).toEqual({ from: '2026-12-01', to: '2026-12-24' })
    for (const wrong of [{}, { from: '2026-12-01' }, { from: '2026-12-10', to: '2026-12-01' }, { from: '2026-02-30', to: '2026-03-01' }, { from: 2026, to: 2026 }, { from: '2026-12-25', to: '2026-12-26' }, { from: '2020-01-01', to: '2026-01-01' }]) expect(periodOf(wrong, now())).toBeNull()
  }))

  test('made where it is already tomorrow, it ends today', () => {
    inZone('America/New_York', () => expect(periodOf({ from: '2026-12-20', to: '2026-12-24' }, now())).toEqual({ from: '2026-12-20', to: '2026-12-23' }))
  })

  test('understands an activity and the time of a report, and nothing else', () => {
    expect(activitySearch({ id: 'a', at: '2026-12-24T00:00:00.000Z', other: 'x' })).toEqual({ id: 'a', at: '2026-12-24T00:00:00.000Z' })
    expect(activitySearch({ id: 42, at: 'yesterday' })).toEqual({ id: '42' })
    expect(activitySearch({ id: ['a'], at: '2026-99-99T00:00:00Z' })).toEqual({})
  })
})

test('a period reads like a person would say it', () => {
  // In the zone the tests run in: the formatters keep the one they were made in.
  const noon = new Date(2026, 11, 24, 12)
  expect(periodLabel({ from: '2026-12-01', to: '2026-12-24' }, noon)).toBe('12월 1일 ~ 오늘')
  expect(periodPhrase({ from: '2026-12-01', to: '2026-12-20' }, noon)).toBe('12월 1일부터 12월 20일까지')
  expect(periodPhrase({ from: '2026-12-03', to: '2026-12-03' }, noon)).toBe('12월 3일에')
  expect(periodPhrase({ from: '2026-12-24', to: '2026-12-24' }, noon)).toBe('오늘')
})
