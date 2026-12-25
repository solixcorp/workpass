/** A period of the activity list: whole days of the person's own clock, as they stand in the address. */
import { formatDay } from '@/lib/format'

/** Plain dates (`2026-12-24`), the first and the last day, both included. */
export type Period = { from: string; to: string }

/** `/activity?…`: one activity, the period of the list, and when a report was sent that the list does not show. */
export type ActivitySearch = { id?: string; from?: string; to?: string; at?: string }

const pad = (value: number, length = 2) => String(value).padStart(length, '0')

/** The day a moment falls on, by this browser's clock. */
export const dayOf = (date: Date) => `${pad(date.getFullYear(), 4)}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`

/** The first moment of a day here; null for what is no date, also 2026-02-30. */
export function startOfDay(day: unknown): Date | null {
  const parts = typeof day === 'string' ? /^(\d{4})-(\d\d)-(\d\d)$/.exec(day) : null
  if (!parts) return null
  const date = new Date(Number(parts[1]), Number(parts[2]) - 1, Number(parts[3]))
  return dayOf(date) === day ? date : null
}

/** By the calendar and not by 24 hours: a day may have 23 or 25 of them. */
export function addDays(day: string, days: number): string {
  const date = startOfDay(day)!
  return dayOf(new Date(date.getFullYear(), date.getMonth(), date.getDate() + days))
}

/** The last `days` days, today included. */
export function lastDays(days: number, now = new Date()): Period {
  const to = dayOf(now)
  return { from: addDays(to, 1 - days), to }
}

/** The server takes no more than this at once. */
const oneYear = (from: string) => addDays(from, 365)

/** What is wrong with a chosen period, or null. Plain dates compare as text. */
export function periodProblem({ from, to }: Period, now = new Date()): string | null {
  if (!startOfDay(from)) return '시작일을 고르세요.'
  if (!startOfDay(to)) return '종료일을 다시 고르세요.'
  const today = dayOf(now)
  if (from > today || to > today) return '오늘까지만 고를 수 있어요.'
  if (to < from) return '종료일이 시작일보다 빨라요.'
  return to > oneYear(from) ? '한 번에 1년까지 볼 수 있어요.' : null
}

/** The period in an address, or null for the usual 30 days. Where it was made it may already be tomorrow. */
export function periodOf({ from, to }: { from?: unknown; to?: unknown }, now = new Date()): Period | null {
  if (typeof from !== 'string' || typeof to !== 'string' || !startOfDay(to)) return null
  const today = dayOf(now)
  const period = { from, to: to > today ? today : to }
  return periodProblem(period, now) ? null : period
}

/** Keeps what the page understands of its address. */
export function activitySearch(search: Record<string, unknown>): ActivitySearch {
  // The address parser turns an id of digits alone into a number.
  const id = typeof search.id === 'number' ? String(search.id) : search.id
  const at = typeof search.at === 'string' && /^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(search.at) && !Number.isNaN(Date.parse(search.at)) ? search.at : null
  return {
    ...(typeof id === 'string' && id && id.length <= 64 ? { id } : {}),
    ...periodOf(search),
    ...(at ? { at } : {}),
  }
}

/** What the server is asked for: from the first moment of the first day up to the start of the day after the last. */
export const periodInstants = ({ from, to }: Period) => ({ from: startOfDay(from)!.toISOString(), to: startOfDay(addDays(to, 1))!.toISOString() })

/** "12월 3일", or "12월 1일 ~ 오늘". */
export function periodLabel({ from, to }: Period, now = new Date()): string {
  const [first, last] = [from, to].map((day) => formatDay(startOfDay(day), { now }))
  return from === to ? first! : `${first} ~ ${last}`
}

/** The same at the start of a sentence: "12월 3일에", "오늘", or "12월 1일부터 오늘까지". */
export function periodPhrase({ from, to }: Period, now = new Date()): string {
  const [first, last] = [from, to].map((day) => formatDay(startOfDay(day), { now }))
  if (from !== to) return `${first}부터 ${last}까지`
  return /\d/.test(first!) ? `${first}에` : first!
}
