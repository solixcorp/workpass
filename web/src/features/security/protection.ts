import type { EnrollmentView } from '@/lib/mfa'

/** What the security page says first: how well the account is protected, and the one thing to do next. */

export type NextStep = 'totp' | 'otp' | 'hotp' | 'passkey'

export type Protection = {
  tone: 'ok' | 'warn'
  title: string
  text: string
  next: NextStep | null
}

type View = Pick<EnrollmentView, 'methods' | 'enabled' | 'mustEnroll'>

/** `passkeys` is null when there are none to speak of: not offered here, or not read yet. */
export function protection(view: View, passkeys: number | null): Protection {
  const of = (key: 'totp' | 'otp' | 'hotp') => view.methods.find((method) => method.key === key)
  const addable = (['totp', 'otp', 'hotp'] as const).find((key) => of(key)?.state === 'available') ?? null
  const used = (['totp', 'otp', 'hotp'] as const).some((key) => of(key)?.state === 'enrolled')

  if (view.mustEnroll && !addable) {
    return { tone: 'warn', title: '2차 인증을 설정해야 해요', text: '지금 설정할 수 있는 방법이 없어요. 관리자에게 문의하세요.', next: null }
  }
  if (view.mustEnroll) {
    return { tone: 'warn', title: '2차 인증을 설정해야 해요', text: '관리자가 필수로 정했어요. 하나를 설정해야 앱을 열 수 있어요.', next: addable }
  }
  if (!view.enabled) {
    const next = addable ?? (passkeys === 0 ? 'passkey' : null)
    if (passkeys) return { tone: 'warn', title: '2차 인증이 꺼져 있어요', text: '패스키는 안전하지만, 비밀번호가 알려지면 비밀번호만으로 로그인할 수 있어요.', next }
    return { tone: 'warn', title: '비밀번호만으로 로그인돼요', text: '비밀번호가 알려지면 누구나 들어올 수 있어요. 확인 방법을 하나 더 설정하세요.', next }
  }
  // The administrator blocked what the account uses: only its backup codes are left.
  if (!used && view.methods.find((method) => method.key === 'duo')?.state !== 'available') {
    return {
      tone: 'warn',
      title: '백업 코드로만 한 번 더 확인할 수 있어요',
      text: addable ? '관리자가 지금 쓰는 방법을 막았어요. 다른 방법을 설정하세요.' : '관리자가 지금 쓰는 방법을 막았어요. 관리자에게 문의하세요.',
      next: addable,
    }
  }
  if (!used) return { tone: 'ok', title: 'Duo 승인으로 한 번 더 확인해요', text: '비밀번호가 알려져도 계정을 지켜요.', next: null }
  if (of('totp')?.state === 'available') {
    return { tone: 'ok', title: '2차 인증을 쓰고 있어요', text: '인증 앱을 더하면 메일이나 문자가 늦어도 바로 확인할 수 있어요.', next: 'totp' }
  }
  if (passkeys === 0) {
    return { tone: 'ok', title: '2차 인증을 쓰고 있어요', text: '패스키를 더하면 비밀번호 없이 빠르고 안전하게 로그인해요.', next: 'passkey' }
  }
  return { tone: 'ok', title: '계정이 잘 보호되고 있어요', text: passkeys ? '2차 인증과 패스키를 쓰고 있어요.' : '비밀번호가 알려져도 2차 인증이 계정을 지켜요.', next: null }
}
