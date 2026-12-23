import type { StepUpMethodUi } from '@/lib/step-up'

/** The kinds of method the list can recommend, best first when nothing speaks against them. */
export type MethodKind = 'app' | 'federation' | 'passkey' | 'password' | 'sms' | 'email'

/**
 * Which method the list puts first. It knows only what this browser has done before and what was already
 * given up in this sign-in, and the service the address's domain belongs to. Never the address itself: a
 * known and an unknown one of the same domain get the same list.
 */
export function recommendedMethod<T extends { kind: MethodKind }>(
  methods: readonly T[],
  { passkeyWorked, passedOver }: { passkeyWorked: boolean; passedOver: ReadonlySet<MethodKind> },
): T | undefined {
  const order: MethodKind[] = ['app', 'federation', ...(passkeyWorked ? (['passkey', 'password'] as const) : (['password', 'passkey'] as const)), 'sms', 'email']
  const ranked = [...methods].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind))
  return ranked.find((method) => !passedOver.has(method.kind)) ?? ranked[0]
}

// Only that it worked once: no email, no account.
const PASSKEY_WORKED = 'workpass:passkey-worked'

export function passkeyWorkedHere(): boolean {
  try {
    return window.localStorage.getItem(PASSKEY_WORKED) === '1'
  } catch {
    return false
  }
}

export function rememberPasskeyWorked(): void {
  try {
    window.localStorage.setItem(PASSKEY_WORKED, '1')
  } catch {
    /* storage unavailable: the list just keeps recommending the password */
  }
}

type SecondKey = StepUpMethodUi['key']

/** Phishing-resistant first, then what needs no delivery, then what is sent. A backup code is for when nothing else is left. */
const SECOND_ORDER: SecondKey[] = ['passkey', 'totp', 'workpass_push', 'sms', 'email', 'duo_push', 'hotp', 'backup_code']

/** Which second factor goes first: the one that last worked in this browser, unless it was given up in this sign-in. */
export function recommendedSecond(
  keys: readonly SecondKey[],
  { worked, passedOver }: { worked: string | null; passedOver: ReadonlySet<SecondKey> },
): SecondKey | undefined {
  const rank = (key: SecondKey) => (key === worked ? -1 : SECOND_ORDER.indexOf(key))
  const ranked = [...keys].sort((a, b) => rank(a) - rank(b))
  return ranked.find((key) => !passedOver.has(key)) ?? ranked[0]
}

// The kind of method only: no account, no destination.
const SECOND_WORKED = 'workpass:second-worked'

export function secondWorkedHere(): string | null {
  try {
    return window.localStorage.getItem(SECOND_WORKED)
  } catch {
    return null
  }
}

export function rememberSecondWorked(key: SecondKey): void {
  // Each backup code works once, so having used one is no reason to suggest the next.
  if (key === 'backup_code') return
  try {
    window.localStorage.setItem(SECOND_WORKED, key)
  } catch {
    /* storage unavailable: the usual order stays */
  }
}
