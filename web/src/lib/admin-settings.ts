/** The settings page (/admin/settings) without its screens: its sections, how values read, and what a change does to people. */

export type SettingEntry = {
  key: string
  group: string
  label: string
  description: string
  type: 'enum' | 'int' | 'number' | 'text'
  options?: Array<{ value: string; label: string; description?: string }>
  min?: number
  max?: number
  step?: number
  maxLength?: number
  unit?: string
  default: string
  value: string
  source: 'admin' | 'env' | 'default'
  updatedAt: string | null
}

export const SETTINGS_SECTIONS = [
  { value: 'general', label: '일반', keys: ['organization.name', 'profile.self_edit_name', 'profile.self_edit_phone_number', 'profile.self_edit_telegram_username', 'profile.self_edit_picture', 'profile.self_edit_email', 'profile.self_edit_username'] },
  { value: 'sign-in', label: '로그인', keys: ['login.allow_passkey', 'login.allow_email_code', 'login.allow_sms_code', 'login.allow_keep_signed_in', 'session.idle_days', 'session.max_days', 'session.trusted_idle_days', 'session.trusted_days'] },
  { value: 'mfa', label: '2차 인증', keys: ['mfa.require', 'mfa.allow_totp', 'mfa.allow_otp', 'mfa.allow_hotp', 'mfa.allow_duo', 'mfa.push_colour_check', 'mfa.exempt_corporate_network', 'mfa.exempt_trusted_device'] },
  { value: 'password', label: '비밀번호', keys: [] },
  { value: 'accounts', label: '계정 만들기', keys: [] },
  { value: 'advanced', label: '고급', keys: ['login.block_unidentified_client', 'fingerprint.min_confidence', 'fingerprint.max_event_age_seconds', 'fingerprint.monthly_limit', 'fingerprint.billing_day', 'network.ip_lookup', 'step_up.challenge_ttl_seconds', 'activation.token_ttl_minutes'] },
] as const satisfies ReadonlyArray<{ value: string; label: string; keys: readonly string[] }>

export type SettingsSection = (typeof SETTINGS_SECTIONS)[number]['value']

/** `?section=` as it came in the address; nothing for the first section or an unknown one. */
export function settingsSearch(search: Record<string, unknown>): { section?: Exclude<SettingsSection, 'general'> } {
  const found = SETTINGS_SECTIONS.find((section) => section.value === search.section)
  return found && found.value !== 'general' ? { section: found.value } : {}
}

/** The section a setting is shown in, or null for one this page does not know (it is then listed under 고급). */
export const sectionOf = (key: string) => SETTINGS_SECTIONS.find((section) => (section.keys as readonly string[]).includes(key)) ?? null

/** On or off as the server reads it: a value from the environment can be another word, and what is on by default takes only `off` for off. */
export const isOn = (entry: Pick<SettingEntry, 'key' | 'default' | 'value'>, value = entry.value) =>
  entry.default === 'on' && !entry.key.startsWith('profile.') ? value !== 'off' : value === 'on'

// Times. The server stores seconds or minutes; people read hours.

export type StoredUnit = '초' | '분'
export type TypedUnit = StoredUnit | '시간'
const SECONDS: Record<TypedUnit, number> = { 초: 1, 분: 60, 시간: 3600 }

/** "15분", "1시간 30분", "24시간", "3일". Always the exact time; what is not a whole number is shown as it is. */
export function durationText(value: string, unit: StoredUnit): string {
  const stored = Number(value)
  if (value.trim() === '' || !Number.isInteger(stored) || stored < 0) return value
  let rest = stored * SECONDS[unit]
  if (rest === 0) return `0${unit}`
  if (rest >= 2 * 86_400 && rest % 86_400 === 0) return `${rest / 86_400}일`
  const parts: string[] = []
  for (const name of ['시간', '분', '초'] as const) {
    const count = Math.floor(rest / SECONDS[name])
    if (count) parts.push(`${count}${name}`)
    rest -= count * SECONDS[name]
  }
  return parts.join(' ')
}

const PRESETS: Record<StoredUnit, readonly number[]> = {
  초: [30, 60, 120, 300, 600, 900, 1800, 3600],
  분: [60, 720, 1440, 2880, 4320],
}

/** The times to choose from within the setting's limits. A stored one that is none of them is in the list too, where it belongs. */
export function durationChoices(entry: Pick<SettingEntry, 'value' | 'min' | 'max'>, unit: StoredUnit): string[] {
  const { min = 0, max = Infinity } = entry
  const presets = PRESETS[unit].filter((value) => value >= min && value <= max).map(String)
  if (presets.includes(entry.value)) return presets
  return [...presets, entry.value].sort((a, b) => Number(a) - Number(b))
}

type Parsed = { error: string } | { error: null; value: string }

/** A typed time in the unit it was typed in, as the exact number the server stores. */
export function storedDuration(typed: string, typedUnit: TypedUnit, entry: Pick<SettingEntry, 'min' | 'max'>, unit: StoredUnit): Parsed {
  const { min = 0, max = Infinity } = entry
  const value = (Number(typed) * SECONDS[typedUnit]) / SECONDS[unit]
  if (typed.trim() === '' || !Number.isInteger(Number(typed)) || !Number.isInteger(value) || value < min || value > max) {
    return { error: `${durationText(String(min), unit)}에서 ${durationText(String(max), unit)} 사이로 입력해 주세요.` }
  }
  return { error: null, value: String(value) }
}

// A share between 0 and 1 is shown in percent. The digits are moved, not calculated, so 0.7 stays 0.7.

function moveDecimals(text: string, places: number): string | null {
  const match = /^(\d+)(?:\.(\d+))?$/.exec(text.trim())
  if (!match) return null
  const [, whole = '', fraction = ''] = match
  const digits = places > 0 ? whole + fraction.padEnd(places, '0') : whole.padStart(1 - places, '0') + fraction
  const point = places > 0 ? whole.length + places : digits.length - fraction.length + places
  const left = digits.slice(0, point).replace(/^0+(?=\d)/, '') || '0'
  const right = digits.slice(point).replace(/0+$/, '')
  return right ? `${left}.${right}` : left
}

export const shareToPercent = (share: string) => moveDecimals(share, 2) ?? share

export function percentToShare(percent: string): Parsed {
  const value = moveDecimals(percent, -2)
  return value === null || Number(value) > 1 ? { error: '0에서 100 사이로 입력해 주세요.' } : { error: null, value }
}

/** The named steps of a number, with a stored one that is none of them where it belongs. */
export function stepChoices(entry: SettingEntry): Array<{ value: string; label: string }> {
  const steps = entry.options ?? []
  if (steps.some((option) => option.value === entry.value)) return steps
  const same = steps.find((option) => Number(option.value) === Number(entry.value))
  if (same) return steps.map((option) => (option === same ? { ...option, value: entry.value } : option))
  const ascending = steps.length > 1 && Number(steps[0]!.value) < Number(steps[steps.length - 1]!.value)
  return [...steps, { value: entry.value, label: settingText(entry) }].sort((a, b) => (ascending ? 1 : -1) * (Number(a.value) - Number(b.value)))
}

/** A setting's value as a person reads it. */
export function settingText(entry: SettingEntry, value = entry.value): string {
  if (entry.type === 'enum') {
    if (value === 'on') return '켜짐'
    if (value === 'off' && entry.options?.length === 2) return '꺼짐'
    return entry.options?.find((option) => option.value === value)?.label ?? value
  }
  if (entry.type === 'int' && (entry.unit === '초' || entry.unit === '분')) return durationText(value, entry.unit)
  if (entry.type === 'int' && entry.options?.length) {
    const named = entry.options.find((option) => Number(option.value) === Number(value))
    if (named) return named.label
  }
  if (entry.type === 'number' && entry.min === 0 && entry.max === 1) {
    const named = entry.options?.find((option) => Number(option.value) === Number(value))
    return named ? named.label : `${entry.options ? '직접 정한 값 ' : ''}${shareToPercent(value)}%`
  }
  return entry.unit ? `${value}${entry.unit}` : value
}

/** 을 or 를 (이/가, 은/는 …) after a word, by whether its last syllable is closed. */
export function withParticle(word: string, closed: string, open: string): string {
  const code = word.charCodeAt(word.length - 1) - 0xac00
  return `${word}${code >= 0 && code < 11_172 && code % 28 > 0 ? closed : open}`
}

/** 으로 or 로: a word ending in ㄹ takes 로 like an open one. */
export function withRo(word: string): string {
  const code = word.charCodeAt(word.length - 1) - 0xac00
  const final = code >= 0 && code < 11_172 ? code % 28 : 0
  return `${word}${final > 0 && final !== 8 ? '으로' : '로'}`
}

/** "오늘 바꿨어요" but "12월 23일에 바꿨어요". */
export const onDay = (day: string) => (/^(오늘|어제)$/.test(day) ? day : `${day}에`)

/** 되돌리기 in a toast. The toast stays until the next text takes its place; it would otherwise go, and that text with it. */
export const undoAction = (undo: () => void) => ({
  label: '되돌리기',
  onClick: (event: { preventDefault: () => void }) => {
    event.preventDefault()
    undo()
  },
})

export type Harm = {
  title: string
  description: string
  confirmLabel: string
  /** Which people the confirmation counts. */
  affected?: 'noPassword' | 'noFactor'
}

const METHOD_NAMES: Record<string, string> = {
  'mfa.allow_totp': '인증 앱',
  'mfa.allow_otp': '메일, 문자 코드',
  'mfa.allow_hotp': '하드웨어 토큰',
  'mfa.allow_duo': 'Duo 푸시',
}

/** What to ask before a change that can keep people out; null for one that cannot. */
export function settingHarm(key: string, next: string): Harm | null {
  if (key === 'mfa.require' && next === 'everyone') {
    return {
      title: '모든 사용자에게 2차 인증을 요구할까요?',
      description: '아직 등록하지 않은 사람은 다음에 로그인할 때 등록을 마쳐야 앱을 열 수 있어요.',
      confirmLabel: '요구하기',
      affected: 'noFactor',
    }
  }
  if (next !== 'off') return null
  if (key === 'login.allow_passkey') {
    return {
      title: '패스키 로그인을 끌까요?',
      description: '패스키로 로그인하던 사람은 비밀번호를 써야 해요. 등록한 패스키는 지워지지 않아요.',
      confirmLabel: '끄기',
      affected: 'noPassword',
    }
  }
  if (key === 'login.allow_email_code' || key === 'login.allow_sms_code') {
    return {
      title: `${key === 'login.allow_email_code' ? '이메일' : '문자'} 코드 로그인을 끌까요?`,
      description: '이 코드로 로그인하던 사람은 비밀번호나 다른 방법을 써야 해요.',
      confirmLabel: '끄기',
      affected: 'noPassword',
    }
  }
  const method = METHOD_NAMES[key]
  if (!method) return null
  return {
    title: `2차 인증에서 ${withParticle(method, '을', '를')} 끌까요?`,
    description: '이 방법만 쓰던 사람은 다른 방법으로 인증하거나 새로 등록해야 해요. 등록한 정보는 지워지지 않아요.',
    confirmLabel: '끄기',
  }
}

// Password rules

export type PasswordRules = { minLength: number; minUpper: number; minLower: number; minDigit: number; minSymbol: number }
const KINDS = [
  ['minUpper', '대문자'],
  ['minLower', '소문자'],
  ['minDigit', '숫자'],
  ['minSymbol', '기호'],
] as const

/** The rules as one sentence: "12자 이상이고, 대문자, 소문자, 숫자를 각각 1개 이상 넣어야 해요." */
export function passwordSentence(rules: PasswordRules): string {
  const needed = KINDS.filter(([name]) => rules[name] > 0).map(([name, label]) => ({ label, count: rules[name] }))
  if (needed.length === 0) return `${rules.minLength}자 이상이면 돼요.`
  const same = needed.every((kind) => kind.count === needed[0]!.count)
  const kinds = same
    ? `${needed.map((kind) => kind.label).join(', ')}를 ${needed.length > 1 ? '각각 ' : ''}${needed[0]!.count}개 이상`
    : `${needed.map((kind) => `${kind.label} ${kind.count}개`).join(', ')} 이상을`
  return `${rules.minLength}자 이상이고, ${kinds} 넣어야 해요.`
}
