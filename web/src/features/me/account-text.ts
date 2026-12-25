/** The words of the changes a person makes to their own account: what is locked, what went wrong, how long to wait. */

import { withParticle } from '../../lib/admin-settings'
import { ApiError } from '../../lib/api'
import { waitText } from '../../lib/wait-text'

/** The one sentence under a section, naming exactly what is closed there. Null when nothing is. */
export function lockNote(labels: readonly string[]): string | null {
  if (!labels.length) return null
  return `${withParticle(listOf(labels), '은', '는')} 관리자만 바꿀 수 있어요.`
}

/** What an administrator who signed in as someone else cannot change for them. Null when none of it is closed. */
export function impersonationNote(labels: readonly string[]): string | null {
  if (!labels.length) return null
  return `다른 사용자로 접속한 동안에는 ${withParticle(listOf(labels), '을', '를')} 바꿀 수 없어요.`
}

const listOf = (labels: readonly string[]) => (labels.length === 2 ? `${withParticle(labels[0]!, '과', '와')} ${labels[1]}` : labels.join(', '))

export { waitText }

export const USERNAME_RULES = '영문, 숫자, 점(.), 밑줄(_), 붙임표(-)로 3자에서 32자까지예요. 첫 글자는 영문이나 숫자이고, 대소문자는 구분하지 않아요. 내 이메일 주소를 그대로 써도 돼요.'

/** What is wrong with a login name before it is sent, or null. The server also refuses a few reserved names. */
export function usernameProblem(input: string, email: string): string | null {
  const name = input.trim().toLowerCase()
  if (!name) return '로그인 이름을 입력하세요.'
  if (name === email.toLowerCase()) return null
  if (!/^[a-z0-9._-]*$/.test(name)) return '영문, 숫자, 점(.), 밑줄(_), 붙임표(-)만 쓸 수 있어요.'
  if (!/^[a-z0-9]/.test(name)) return '첫 글자는 영문이나 숫자여야 해요.'
  if (name.length < 3 || name.length > 32) return '3자에서 32자까지 입력하세요.'
  return null
}

type Body = { reason?: unknown; attemptsLeft?: unknown; retryAfterSeconds?: unknown }

const bodyOf = (error: unknown): Body => (error instanceof ApiError && error.body && typeof error.body === 'object' ? (error.body as Body) : {})

export const reasonOf = (error: unknown): string | null => {
  const { reason } = bodyOf(error)
  return typeof reason === 'string' ? reason : null
}

/** Seconds the server asks to wait, 0 when it did not say. */
export function retryOf(error: unknown): number {
  const seconds = bodyOf(error).retryAfterSeconds
  if (typeof seconds === 'number' && seconds > 0) return Math.ceil(seconds)
  return error instanceof ApiError ? (error.retryAfter ?? 0) : 0
}

export type Channel = 'phone' | 'email' | 'username' | 'name'

const SAID: Record<string, string> = {
  field_locked: '관리자가 이 항목을 잠갔어요. 바꾸려면 관리자에게 문의하세요.',
  settings_unavailable: '설정을 확인하지 못했어요. 잠시 후 다시 시도하세요.',
  verification_unavailable: '본인 확인 상태를 불러오지 못했어요. 잠시 후 다시 시도하세요.',
  stale: '그 사이에 계정 정보가 바뀌었어요. 새로고침한 뒤 다시 시도하세요.',
  invalid_phone: '010으로 시작하는 휴대폰 번호 11자리를 입력하세요.',
  already_verified: '이미 확인된 번호예요.',
  no_number: '확인할 번호가 없어요.',
  budget_unavailable: '지금은 요청을 처리할 수 없어요. 잠시 후 다시 시도하세요.',
  phone_conflict: '이 번호는 쓸 수 없어요. 다른 번호를 입력하세요.',
  invalid_email: '올바른 이메일 주소를 입력하세요.',
  unchanged: '지금 쓰는 이메일이에요.',
  domain_not_allowed: '이 도메인의 주소는 쓸 수 없어요.',
  email_conflict: '이 이메일은 쓸 수 없어요. 다른 주소를 입력하세요.',
  username_conflict: '이 로그인 이름은 쓸 수 없어요. 다른 이름을 입력하세요.',
  // The form checks the rest, so what the server still refuses is a reserved name.
  invalid_username: '예약된 이름이라 쓸 수 없어요. 다른 이름을 입력하세요.',
  invalid_code: '6자리 코드를 입력하세요.',
  no_code: '쓸 수 있는 코드가 없어요. 새 코드를 받아 주세요.',
  expired: '코드가 만료됐어요. 새 코드를 받아 주세요.',
  impersonation_not_allowed: '다른 사용자로 접속한 동안에는 이 정보를 바꿀 수 없어요.',
  email_group_rule_conflict: '이 주소로 바꾸면 속한 그룹이 달라져요. 직접 바꿀 수 없으니 관리자에게 변경을 요청하세요.',
  name_group_rule_conflict: '이 이름으로 바꾸면 속한 그룹이 달라져요. 직접 바꿀 수 없으니 관리자에게 변경을 요청하세요.',
}

/** What a refused change says to the person. */
export function failureText(error: unknown, channel: Channel): string {
  if (error instanceof ApiError && error.codeLocked) {
    const wait = retryOf(error)
    return `코드를 여러 번 잘못 입력해 잠겼어요. ${wait ? `${waitText(wait)} 뒤에` : '잠시 후'} 다시 시도하세요.`
  }
  const reason = reasonOf(error)
  const sent = channel === 'phone' ? '문자를' : '메일을'
  const later = retryOf(error) ? `${waitText(retryOf(error))} 뒤에` : '잠시 후'
  if (reason === 'wrong') {
    const left = bodyOf(error).attemptsLeft
    return typeof left === 'number' ? `코드가 맞지 않아요. ${left}번 더 입력할 수 있어요.` : '코드가 맞지 않아요.'
  }
  if (reason === 'too_soon') return `조금 전에 ${sent} 보냈어요. ${later} 다시 받을 수 있어요.`
  if (reason === 'too_many') return channel === 'username' ? `로그인 이름을 너무 자주 바꿨어요. ${later} 다시 시도하세요.` : `코드를 너무 많이 요청했어요. ${later} 다시 시도하세요.`
  if (reason === 'rate_limited') return `요청이 많아요. ${later} 다시 시도하세요.`
  if (reason === 'too_many_attempts') return '시도 횟수를 넘었어요. 새 코드를 받아 주세요.'
  if (reason === 'delivery_failed') return `${sent} 보내지 못했어요. ${channel === 'phone' ? '번호' : '주소'}를 확인하거나 잠시 후 다시 시도하세요.`
  if (reason === 'unavailable') {
    // 503 is a check that cannot run just now; otherwise sending is not set up.
    if (error instanceof ApiError && error.status === 503 && channel === 'phone') return '지금은 코드를 확인할 수 없어요. 잠시 후 다시 시도하세요.'
    return channel === 'phone' ? '지금은 문자를 보낼 수 없어요. 관리자에게 문의하세요.' : '지금은 메일을 보낼 수 없어요. 잠시 후 다시 시도하세요.'
  }
  if (reason && SAID[reason]) return SAID[reason]
  return error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '처리하지 못했어요. 잠시 후 다시 시도하세요.'
}
