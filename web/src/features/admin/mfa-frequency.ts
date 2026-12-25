/*
 * How often an app that needs a second factor asks for it (`mfaMaxAgeSeconds`). Free of React.
 *   null: once per WorkPass sign-in · 0: every time the app is opened · 60 to 86400: not again for that many seconds
 */

export const MIN_AGE = 60
export const MAX_AGE = 86_400

export type Frequency = { every: 'sign-in' | 'time' | 'opening'; amount: string; unit: 'minutes' | 'hours' }

/** The choices, each with what the person who opens the app will notice. */
export const FREQUENCIES: Array<{ every: Frequency['every']; label: string; hint: string }> = [
  { every: 'sign-in', label: '로그인할 때 한 번', hint: 'WorkPass에 로그인하면서 확인했다면 이 앱에서는 다시 묻지 않아요.' },
  { every: 'time', label: '일정 시간마다', hint: '한 번 확인하면 정한 시간 동안은 묻지 않고 바로 열려요.' },
  { every: 'opening', label: '앱을 열 때마다', hint: '방금 확인했더라도 이 앱을 열 때마다 다시 확인해요.' },
]

export function frequencyOf(seconds: number | null | undefined): Frequency {
  if (seconds === 0) return { every: 'opening', amount: '30', unit: 'minutes' }
  if (seconds == null) return { every: 'sign-in', amount: '30', unit: 'minutes' }
  return seconds % 3600 === 0
    ? { every: 'time', amount: String(seconds / 3600), unit: 'hours' }
    : { every: 'time', amount: String(Math.round(seconds / 60)), unit: 'minutes' }
}

/** The value to save, or why there is none. What was not touched is saved as it was stored, to the second. */
export function secondsOf(chosen: Frequency, stored: number | null | undefined): { seconds: number | null } | { problem: string } {
  if (chosen.every === 'sign-in') return { seconds: null }
  if (chosen.every === 'opening') return { seconds: 0 }
  const amount = chosen.amount.trim()
  const before = frequencyOf(stored)
  if (stored && before.amount === amount && before.unit === chosen.unit) return { seconds: stored }
  if (!amount) return { problem: '시간을 입력하세요.' }
  if (!/^\d+$/.test(amount)) return { problem: '시간은 숫자로만, 소수점 없이 입력하세요.' }
  const seconds = Number(amount) * (chosen.unit === 'hours' ? 3600 : 60)
  if (seconds < MIN_AGE || seconds > MAX_AGE) return { problem: '1분에서 24시간 사이로 입력하세요.' }
  return { seconds }
}

/** "로그인할 때 한 번", "1시간 30분마다", "앱을 열 때마다". */
export function frequencyText(seconds: number | null | undefined): string {
  if (seconds == null) return '로그인할 때 한 번'
  if (seconds === 0) return '앱을 열 때마다'
  const parts = [[Math.floor(seconds / 3600), '시간'], [Math.floor((seconds % 3600) / 60), '분'], [seconds % 60, '초']] as const
  return `${parts.filter(([count]) => count).map(([count, unit]) => `${count}${unit}`).join(' ')}마다`
}
