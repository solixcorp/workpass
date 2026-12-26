import { ApiError } from '@/lib/api'

/** The sign-in that the server has answered for as an installed app. Only one is kept: a new sign-in replaces it. */
export const TOLD_KEY = 'workpass.session-app-told'

type Store = Pick<Storage, 'getItem' | 'setItem'>

function browserStore(): Store | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

export function toldAlready(sessionId: string, store: Store | null = browserStore()): boolean {
  try {
    return store?.getItem(TOLD_KEY) === sessionId
  } catch {
    return false
  }
}

function markTold(sessionId: string, store: Store | null): void {
  try {
    store?.setItem(TOLD_KEY, sessionId)
  } catch {
    // Without storage it is told again on the next load.
  }
}

/** The server's answer ends it for good: 200, or 409 when this sign-in cannot be lengthened. A failure to reach it, or a 5xx, may be tried again later. */
export function answered(cause: unknown): boolean {
  return cause instanceof ApiError && cause.status === 409
}

/** Says once per sign-in that it is used as the installed app. Never throws and never shows anything. */
export async function tellSessionApp(sessionId: string, post: () => Promise<unknown>, store: Store | null = browserStore()): Promise<void> {
  if (toldAlready(sessionId, store)) return
  try {
    await post()
  } catch (cause) {
    if (!answered(cause)) return
  }
  markTold(sessionId, store)
}
