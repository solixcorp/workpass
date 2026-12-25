import { normalizeIdentifier } from '@/lib/opaque'

/**
 * The email of the person who chose "로그인 상태 유지" in this browser. The next sign-in here starts after
 * the email step. Only the address, never a proof: the server asks for the password or the passkey as always,
 * and answers a kept address exactly as it answers a typed one.
 */
const KEPT = 'workpass:kept-account'

export function keptAccount(): string | null {
  try {
    const email = normalizeIdentifier(window.localStorage.getItem(KEPT) ?? '')
    return email && email.length <= 254 ? email : null
  } catch {
    return null
  }
}

/** Null forgets it. */
export function keepAccount(email: string | null): void {
  try {
    if (email) window.localStorage.setItem(KEPT, email)
    else window.localStorage.removeItem(KEPT)
  } catch {
    /* storage unavailable: the email is typed every time */
  }
}
