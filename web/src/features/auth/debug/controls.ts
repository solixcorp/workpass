import type { After, Op, Speed } from './server'

/** What the panel calls everything, and how it presses the page's own controls. Free of React. */

type Choice<T extends string = string> = [value: T, label: string]

const FAILS: Choice[] = [['limit', '요청 너무 많음'], ['error', '서버 오류'], ['offline', '연결 끊김']]
const EXPIRED: Choice = ['expired', '시간 만료']
const MISSES: Choice = ['misses', '세 번 틀림']

/** Every answer each request can get, the good one first. */
export const OUTCOMES: Record<Op, Choice[]> = {
  start: [['ok', '첫 화면'], ['location', '위치부터 확인'], ...FAILS],
  identify: [['ok', '방법 목록'], ['password', '비밀번호만'], EXPIRED, ...FAILS],
  choose: [['ok', '열림'], EXPIRED, ...FAILS],
  password: [['ok', '맞음'], ['wrong', '틀림'], ['otp', '시도 많음 → OTP'], ['otp-device', '위험한 기기 → OTP'], ['denied', '계정 거부'], ['location', '허용 장소 밖'], ['unavailable', '로그인 불가'], ...FAILS],
  otp: [['ok', '맞음'], ['wrong', '틀림'], ['denied', '계정 거부'], ['location', '허용 장소 밖'], ...FAILS],
  send: [['ok', '보냄'], ['mismatch', '번호가 다름'], MISSES, EXPIRED, ...FAILS],
  verify: [['ok', '맞음'], ['wrong', '틀림'], ['denied', '계정 거부'], ['location', '허용 장소 밖'], EXPIRED, ...FAILS],
  link: [['ok', '보냄'], EXPIRED, ...FAILS],
  passkey: [['ok', '확인됨'], ['cancel', '창을 닫음'], ['refused', '거부됨'], ['location', '허용 장소 밖'], ...FAILS],
  location: [['ok', '장소 안'], ['outside', '장소 밖'], ['blocked', '브라우저가 막음'], ['unavailable', '확인 불가'], ...FAILS],
  federation: [['ok', '이동'], ['gone', '없어진 서비스'], ['down', '서비스 연결 불가'], ['limit', '요청 너무 많음'], ['offline', '연결 끊김']],
  second: [['ok', '맞음'], ['wrong', '틀림'], ...FAILS],
  'second-send': [['ok', '보냄'], ['mismatch', '번호·이메일이 다름'], MISSES, ['undeliverable', '보낼 수 없음'], ...FAILS],
  'second-passkey': [['ok', '확인됨'], ['cancel', '창을 닫음'], ['refused', '거부됨'], ...FAILS],
  push: [['ok', '승인'], ['denied', '거절'], ...FAILS],
}

export const AFTERS: Choice<After>[] = [
  ['done', '바로 끝'], ['second', '2차 인증'], ['enroll', '보안 방법 등록'], ['app-second', '앱이 2차 인증 요구'], ['forbidden', '앱 권한 없음'],
  ['again', '앱이 다시 로그인 요구'], ['expired', '로그인 요청 만료'], ['limit', '요청 너무 많음'], ['error', '서버 오류'], ['offline', '연결 끊김'],
]
/** Those after which the last requests are still to come, so the choice matters. */
export const PROVES: ReadonlySet<Op> = new Set<Op>(['password', 'otp', 'verify', 'passkey', 'second', 'second-passkey', 'push'])

export const SPEED_LABELS: Choice<Speed>[] = [['normal', '보통'], ['slow', '3.5초'], ['late', '8초'], ['never', '답 없음']]

const ACTIONS: Record<string, Op> = {
  identify: 'identify', 'opaque-password': 'password', 'authenticator-code': 'otp', 'send-code': 'send', 'verify-code': 'verify', passkey: 'passkey', 'share-location': 'location',
}

/** Which request a control of the page sends. Null: it only opens something. */
export function opOf(control: string, action: string | null): Op | null {
  if (control === 'submit') return ACTIONS[action ?? ''] ?? null
  if (control.startsWith('second-factor:')) return control.endsWith(':send') ? 'second-send' : 'second'
  if (control.includes('federation:')) return 'federation'
  if (control === 'method:passkey') return 'second-passkey'
  if (control === 'method:duo_push') return 'push'
  if (control.startsWith('method:aut')) return 'choose'
  const others: Record<string, Op> = { passkey: 'passkey', load: 'start', cancel: 'start', leave: 'start', 'skip-location': 'start', 'switch-method': 'choose', 'resend-code': 'send', 'request-link': 'link' }
  return others[control] ?? null
}

/** The controls on the page now, in their order. */
export function controlsOn(root: ParentNode): { name: string; label: string }[] {
  const seen = new Map<string, string>()
  for (const control of root.querySelectorAll<HTMLElement>('.auth-page [data-control]')) {
    const name = control.dataset.control!
    const label = name.startsWith('method:') ? (control.querySelector('.font-medium')?.textContent ?? control.closest('section')?.getAttribute('aria-label') ?? '') : control.textContent!
    if (!seen.has(name)) seen.set(name, name === 'cancel' || name === 'leave' ? '계정 변경' : label.trim())
  }
  return [...seen].map(([name, label]) => ({ name, label }))
}

export type FieldKind = 'email' | 'password' | 'code' | 'last4' | 'text'
type PageField = { input: HTMLInputElement; kind: FieldKind; name: string }

/** The field of the step on the screen. */
export function fieldOn(root: ParentNode): PageField | null {
  const input = root.querySelector<HTMLInputElement>('.auth-step form input:not([type=hidden], [type=checkbox])')
  if (!input) return null
  const kind = input.maxLength === 4 ? 'last4' : input.maxLength === 6 ? 'code' : input.autocomplete.includes('current-password') ? 'password' : input.type === 'email' || input.autocomplete.includes('username') ? 'email' : 'text'
  return { input, kind, name: root.querySelector<HTMLElement>('.auth-step form [type=submit][data-control]')?.dataset.control ?? '' }
}

/** Types into the page's field the way the browser would, so React hears of it. */
export function type(input: HTMLInputElement, value: string): void {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value)
  input.dispatchEvent(new Event('input', { bubbles: true }))
}

const SAMPLE: Record<FieldKind, string> = { email: 'tester@example.com', password: 'debug-password', code: '123456', last4: '1234', text: 'debug-00001' }
const drawn = () => new Promise((resolve) => setTimeout(resolve, 60))

/** Presses a control. A form with an empty field is filled in first; `value` replaces what is in it. */
export async function press(root: ParentNode, control: string, value?: string): Promise<void> {
  const target = root.querySelector<HTMLElement>(`.auth-page [data-control="${CSS.escape(control)}"]`)
  const form = target?.getAttribute('type') === 'submit' ? target.closest('form') : null
  if (!form) return target?.click()
  const field = fieldOn(root)
  if (field && (value !== undefined || !field.input.value)) {
    type(field.input, value ?? SAMPLE[field.kind])
    await drawn()
  }
  form.requestSubmit()
}
