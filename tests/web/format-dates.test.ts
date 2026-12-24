import { describe, expect, test } from 'bun:test'
import { formatDateTime, formatDay, formatExact, formatTime, formatWhen } from '../../web/src/lib/format'

const timeZone = 'Asia/Seoul'
// 2026-12-24 09:00 in Seoul.
const now = '2026-12-24T00:00:00Z'
const at = { now, timeZone }

describe('dates on the screens', () => {
  test('exact places leave the seconds out, the audit detail keeps them', () => {
    expect(formatDateTime('2026-12-22T22:06:16Z', { timeZone })).toBe('2026. 12. 23. 오전 7:06')
    expect(formatExact('2026-12-22T22:06:16Z', { timeZone })).toBe('2026. 12. 23. 오전 7:06:16')
    expect(formatTime('2026-12-22T22:06:16Z', { timeZone })).toBe('오전 7:06')
  })

  test('today, yesterday and tomorrow are named', () => {
    expect(formatDay('2026-12-23T22:06:00Z', at)).toBe('오늘')
    expect(formatWhen('2026-12-23T22:06:00Z', at)).toBe('오늘 오전 7:06')
    expect(formatWhen('2026-12-23T00:00:00Z', at)).toBe('어제')
    expect(formatWhen('2026-12-25T00:00:00Z', at)).toBe('내일 오전 9:00')
    expect(formatWhen('2026-12-21T00:00:00Z', at)).toBe('12월 21일')
  })

  test('midnight in the zone decides the day, not 24 hours', () => {
    // 23:59:59 and 00:00:00 in Seoul.
    expect(formatDay('2026-12-23T14:59:59Z', at)).toBe('어제')
    expect(formatDay('2026-12-23T15:00:00Z', at)).toBe('오늘')
    // The same instant is still the day before in UTC.
    expect(formatDay('2026-12-23T15:00:00Z', { now, timeZone: 'UTC' })).toBe('어제')
  })

  test('another year is written out, and new year’s eve is still yesterday', () => {
    expect(formatDay('2025-12-23T00:00:00Z', at)).toBe('2025년 12월 23일')
    expect(formatDay('2027-01-05T00:00:00Z', at)).toBe('2027년 1월 5일')
    const newYear = { now: '2026-12-31T16:00:00Z', timeZone }
    expect(formatDay('2026-12-31T14:00:00Z', newYear)).toBe('어제')
    expect(formatDay('2026-12-30T14:00:00Z', newYear)).toBe('2026년 12월 30일')
  })

  test('nothing and nonsense are a dash', () => {
    for (const value of [null, undefined, '', 'not a date']) {
      for (const format of [formatDateTime, formatExact, formatDay, formatWhen, formatTime]) expect(format(value)).toBe('—')
    }
  })
})
