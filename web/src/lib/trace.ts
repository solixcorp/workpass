/** `2026-12-23 16:48`, in the person's own time. */
export function stampOf(at: number): string {
  const date = new Date(at)
  const two = (value: number) => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} ${two(date.getHours())}:${two(date.getMinutes())}`
}

/** What 복사 puts on the clipboard: error code, trace code and time, on one line. */
export function reportLine(code: string, trace: string | null, at: number): string {
  return [code, trace, stampOf(at)].filter(Boolean).join(' ')
}

/** WP-XXXX-XXXX-XXXX in Crockford base32: the only shape accepted from an address. */
const TRACE = /^WP(?:-[0-9A-HJKMNP-TV-Z]{4}){3}$/

export function traceFrom(value: unknown): string | null {
  return typeof value === 'string' && TRACE.test(value) ? value : null
}
