/**
 * The code of the short sign-out link in a text message, `/t/<code>` (src/security/sign-out-link.ts).
 * Shared by the Worker, which makes it, and the page, which reads it.
 *
 * Eight characters from 32 that cannot be mistaken for one another: no 0/O, 1/I/l, and capitals only.
 * The last character's place in the alphabet, even or odd, tells which page to show. It is part of the
 * code, so the page needs to ask nobody which kind it is.
 */
export const SHORT_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'
export const SHORT_CODE_LENGTH = 8

/** `sign_out` after a sign-in that got in; `password` after one kept out that had the right password. */
export type ShortCodeKind = 'sign_out' | 'password'

const SHAPE = new RegExp(`^[${SHORT_CODE_ALPHABET}]{${SHORT_CODE_LENGTH}}$`)

/** The code in its one written form, or null. Small letters are read as capitals. */
export function readShortCode(value: string): string | null {
  const code = value.toUpperCase()
  return SHAPE.test(code) ? code : null
}

export function shortCodeKind(code: string): ShortCodeKind {
  return SHORT_CODE_ALPHABET.indexOf(code.at(-1) ?? '') % 2 === 1 ? 'password' : 'sign_out'
}
