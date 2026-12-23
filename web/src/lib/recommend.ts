/** The kinds of method the list can recommend, best first when nothing speaks against them. */
export type MethodKind = 'app' | 'passkey' | 'password'

/**
 * Which method the list puts first. It knows only what this browser has done before and what was already
 * given up in this sign-in, never the address: a known and an unknown one get the same list.
 */
export function recommendedMethod<T extends { kind: MethodKind }>(
  methods: readonly T[],
  { passkeyWorked, passedOver }: { passkeyWorked: boolean; passedOver: ReadonlySet<MethodKind> },
): T | undefined {
  const order: MethodKind[] = passkeyWorked ? ['app', 'passkey', 'password'] : ['app', 'password', 'passkey']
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
