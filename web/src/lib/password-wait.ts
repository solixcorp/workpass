import { waitText } from './wait-text'

/*
 * Password proofs of a signed-in person share one allowance (10 starts per 15 minutes) and the server says how
 * long is left in a 429. `opaqueConfirmPassword` notes it here, for the dialogs that ask for the password to say
 * how long to wait.
 */

let until = 0

export function notePasswordWait(seconds: number, now = Date.now()) {
  if (seconds > 0) until = now + seconds * 1000
}

/** A refused proof's wait, kept for `passwordWaitText`. */
export async function notePasswordRefusal(response: Response) {
  notePasswordWait(waitOfAnswer(response.headers, await response.json().catch(() => null)))
}

/** The wait the server asked for in a 429 answer: its `Retry-After` header, else `retryAfter` in the body. */
export function waitOfAnswer(headers: Pick<Headers, 'get'>, body: unknown): number {
  const header = Number(headers.get('Retry-After'))
  if (Number.isFinite(header) && header > 0) return Math.ceil(header)
  const inBody = (body as { retryAfter?: unknown } | null)?.retryAfter
  return typeof inBody === 'number' && inBody > 0 ? Math.ceil(inBody) : 0
}

/** What a refused password proof tells the person. `seconds` when the caller knows the wait, else the one last noted. */
export function passwordWaitText(seconds?: number | null, now = Date.now()): string {
  const left = seconds && seconds > 0 ? seconds : Math.max(0, Math.ceil((until - now) / 1000))
  return left ? `비밀번호 확인을 너무 많이 시도했어요. ${waitText(left)} 뒤에 다시 시도하세요.` : '비밀번호 확인을 너무 많이 시도했어요. 잠시 후 다시 시도하세요.'
}
