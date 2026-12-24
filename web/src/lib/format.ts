/**
 * How dates read. Lists say the day (`formatDay`, `formatWhen`), places that need the hour and minute use
 * `formatDateTime`, and only an audit record shows seconds (`formatExact`). A list puts `formatDateTime`
 * in the `title` of what it shortens.
 */
type DateInput = string | number | Date | null | undefined
/** `now` and `timeZone` are for tests; screens use the browser's clock and zone. */
type DateOptions = { now?: DateInput; timeZone?: string }

const formatters = new Map<string, Intl.DateTimeFormat>()

function formatter(timeZone: string | undefined, options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const key = `${timeZone ?? ''}|${JSON.stringify(options)}`
  let found = formatters.get(key)
  if (!found) {
    found = new Intl.DateTimeFormat('ko-KR', { ...options, timeZone })
    formatters.set(key, found)
  }
  return found
}

function parse(value: DateInput): Date | null {
  if (value === null || value === undefined || value === '') return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

/** The date and time to the minute: "2026. 12. 23. 오전 7:06". */
export function formatDateTime(value: DateInput, options: DateOptions = {}): string {
  const date = parse(value)
  return date ? formatter(options.timeZone, { dateStyle: 'medium', timeStyle: 'short' }).format(date) : '—'
}

/** The date and time to the second, for the detail of one record. */
export function formatExact(value: DateInput, options: DateOptions = {}): string {
  const date = parse(value)
  return date ? formatter(options.timeZone, { dateStyle: 'medium', timeStyle: 'medium' }).format(date) : '—'
}

/** The calendar day in the zone: its year, and its number counted from 1970. */
function calendarDay(date: Date, timeZone: string | undefined): { year: number; day: number } {
  const parts = formatter(timeZone, { year: 'numeric', month: 'numeric', day: 'numeric' }).formatToParts(date)
  const part = (type: string) => Number(parts.find((entry) => entry.type === type)?.value)
  return { year: part('year'), day: Date.UTC(part('year'), part('month') - 1, part('day')) / 86_400_000 }
}

/** "오늘", "어제", "내일", "12월 23일", and "2025년 12월 23일" for another year. */
export function formatDay(value: DateInput, options: DateOptions = {}): string {
  const date = parse(value)
  if (!date) return '—'
  const then = calendarDay(date, options.timeZone)
  const today = calendarDay(parse(options.now) ?? new Date(), options.timeZone)
  const apart = then.day - today.day
  if (apart === 0) return '오늘'
  if (apart === -1) return '어제'
  if (apart === 1) return '내일'
  return formatter(options.timeZone, { year: then.year === today.year ? undefined : 'numeric', month: 'long', day: 'numeric' }).format(date)
}

/** `formatDay`, with the time for today and tomorrow: "오늘 오전 7:06". */
export function formatWhen(value: DateInput, options: DateOptions = {}): string {
  const date = parse(value)
  if (!date) return '—'
  const day = formatDay(date, options)
  return day === '오늘' || day === '내일' ? `${day} ${formatTime(date, options)}` : day
}

/** The hour and minute alone, for a list already grouped by day: "오전 7:06". */
export function formatTime(value: DateInput, options: DateOptions = {}): string {
  const date = parse(value)
  return date ? formatter(options.timeZone, { timeStyle: 'short' }).format(date) : '—'
}
