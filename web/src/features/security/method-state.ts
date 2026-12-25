import { formatDay } from '@/lib/format'
import type { EnrollmentView, MfaMethodKey } from '@/lib/mfa'
import type { NextStep } from './protection'
import type { MethodView } from './views'

/** What the security page and the pages behind it say about each way to sign in. */

type View = Pick<EnrollmentView, 'methods' | 'hotpTokens' | 'backupCodes' | 'disable'>
type Codes = 'sms' | 'email'

export const NOT_SET = '설정하지 않았어요'
const FAILED = '불러오지 못했어요'

export const methodOf = (view: Pick<EnrollmentView, 'methods'>, key: MfaMethodKey) => view.methods.find((method) => method.key === key)

/** Codes go to the verified phone when there is one, or else to the account's email address. */
export const codesBy = (view: Pick<EnrollmentView, 'methods'>): Codes => (methodOf(view, 'otp')?.signIn?.icon === 'sms' ? 'sms' : 'email')

export const codesLabel = (by: Codes) => (by === 'sms' ? '문자 코드' : '이메일 코드')

/** The page where the next step is taken. */
export const stepView = (step: NextStep, by: Codes) => (step === 'otp' && by === 'sms' ? 'sms' : step)

export function nextLabel(step: NextStep, by: Codes): string {
  if (step === 'otp') return `${codesLabel(by)} 설정`
  return { totp: '인증 앱 설정', hotp: '보안 토큰 등록', passkey: '패스키 추가' }[step]
}

/** Why a method cannot be used, or null when it can. A method the server does not name cannot either. */
export function whyNot(view: Pick<EnrollmentView, 'methods'>, key: MfaMethodKey): string | null {
  const state = methodOf(view, key)?.state
  if (state === 'enrolled' || state === 'available') return null
  return state === 'blocked' ? '관리자가 막았어요.' : '회사에서 아직 준비하지 않았어요.'
}

/**
 * Does the account have this method switched on? The server only calls it `blocked` once the administrator
 * has blocked it, so then it shows in what is left: backup codes come with the authenticator app, and
 * something to turn off means the codes are on.
 */
export function isOn(view: View, key: 'totp' | 'otp'): boolean {
  const state = methodOf(view, key)?.state
  if (state === 'enrolled') return true
  if (state !== 'blocked') return false
  return key === 'totp' ? view.backupCodes.available : view.disable.available || Boolean(view.disable.blockedReason)
}

function tokensHint(tokens: View['hotpTokens'], blocked: boolean): string {
  const waiting = tokens.filter((token) => !token.verified).length
  const count = `토큰 ${tokens.length}개`
  if (blocked) return `${count} · 관리자가 막았어요`
  if (!waiting) return count
  return waiting === tokens.length ? `${count} · 확인이 필요해요` : `${count} · ${waiting}개는 확인이 필요해요`
}

/** How many there are; `null` when that could not be read, `off` when this server has none. */
type Count = number | null | 'off'

export type MethodLine = { view: MethodView; label: string; hint: string | null }
export type Unavailable = { label: string; why: string }

/** `view` is null when it could not be read: the rest is still shown. */
export function methodLines(
  view: View | null,
  { passkeys, devices, computers = 0, passwordChangedAt, phone = null, now }: {
    passkeys: Count; devices: number | null; computers?: number; passwordChangedAt: string | null
    /** `null` when it could not be read: codes are then one line, by whichever way they go. */
    phone?: { verified: boolean; smsAvailable: boolean } | null
    now?: Date
  },
): { lines: MethodLine[]; unavailable: Unavailable[] } {
  const lines: MethodLine[] = []
  const unavailable: Unavailable[] = []
  const counted = (count: number | null, some: string) => (count === null ? FAILED : count === 0 ? '아직 없어요' : some)

  if (passkeys === 'off') unavailable.push({ label: '패스키', why: '회사에서 쓰지 않아요.' })
  else lines.push({ view: 'passkey', label: '패스키', hint: counted(passkeys, `패스키 ${passkeys}개`) })
  lines.push({ view: 'password', label: '비밀번호', hint: passwordChangedAt ? `${formatDay(passwordChangedAt, { now })} 변경` : null })

  if (view) {
    const factors = [
      { key: 'totp', label: '인증 앱', on: isOn(view, 'totp') ? '사용 중' : null },
      { key: 'otp', label: phone ? '이메일 코드' : codesLabel(codesBy(view)), on: isOn(view, 'otp') ? '사용 중' : null },
      { key: 'hotp', label: '보안 토큰', on: view.hotpTokens.length ? tokensHint(view.hotpTokens, whyNot(view, 'hotp') !== null) : null },
      { key: 'duo', label: 'Duo', on: null },
    ] as const
    for (const { key, label, on } of factors) {
      if (!methodOf(view, key)) continue
      // Codes by text always have a line of their own, also while the number still has to be confirmed.
      if (key === 'otp' && phone) {
        const name = '휴대폰으로 코드 받기'
        const why = methodOf(view, 'otp')?.state === 'blocked' ? '관리자가 막았어요.' : phone.smsAvailable ? null : '회사에서 아직 준비하지 않았어요.'
        const used = phone.verified && isOn(view, 'otp')
        if (why && used) lines.push({ view: 'sms', label: name, hint: '켜져 있지만 지금은 쓸 수 없어요' })
        else if (why) unavailable.push({ label: name, why })
        else lines.push({ view: 'sms', label: name, hint: used ? '사용 중' : phone.verified ? NOT_SET : '휴대폰 번호 확인이 필요해요' })
      }
      const why = whyNot(view, key)
      // Blocked, and the account still has it: its page is where it can be turned off or deleted.
      if (why && on) lines.push({ view: key, label, hint: key === 'hotp' ? on : '켜져 있지만 관리자가 막았어요' })
      else if (why) unavailable.push({ label, why })
      else lines.push({ view: key, label, hint: on ?? (key === 'duo' ? '회사 Duo에 등록했다면 쓸 수 있어요' : NOT_SET) })
    }
  }

  lines.push({
    view: 'push',
    label: '승인 기기',
    hint: devices === 0 && computers > 0 ? '컴퓨터로는 더 이상 승인할 수 없어요. 휴대폰을 등록하세요.' : counted(devices, `휴대폰·태블릿 ${devices}대`),
  })
  return { lines, unavailable }
}
