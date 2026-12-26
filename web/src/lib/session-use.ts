import { ApiError } from '@/lib/api'

/** The last time the server was told that the page is in use. Shared by the tabs of this browser. */
export const USED_KEY = 'workpass.session-use-at'
/** The server wants to hear it at most this often. */
export const USE_EVERY_MS = 5 * 60_000

type Store = Pick<Storage, 'getItem' | 'setItem'>

function browserStore(): Store | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

function lastTold(store: Store | null): number | null {
  try {
    const at = Number(store?.getItem(USED_KEY))
    return Number.isFinite(at) && at > 0 ? at : null
  } catch {
    return null
  }
}

/** Whether a trusted tap or key press, with nothing sent for five minutes, is to be told. Records it when it is. */
export function dueNow(now: number, store: Store | null, memory: { at: number | null }): boolean {
  const last = Math.max(memory.at ?? 0, lastTold(store) ?? 0)
  if (last && now - last < USE_EVERY_MS && now >= last) return false
  memory.at = now
  try {
    store?.setItem(USED_KEY, String(now))
  } catch {
    // Without storage this page still keeps to the time.
  }
  return true
}

type Options = {
  /** Whether the page showing now is a signed-in one. Asked when the person acts, never before. */
  signedIn: () => boolean
  send: () => Promise<unknown>
  /** The server says the sign-in has ended. */
  ended: () => void
  now?: () => number
  store?: Store | null
}

/** The listener for `pointerdown` and `keydown`. A script's event, a page that is not signed in and a recent tell send nothing. */
export function sessionUseListener({ signedIn, send, ended, now = Date.now, store = browserStore() }: Options): (event: Event) => void {
  const memory = { at: null as number | null }
  let sending = false
  return (event) => {
    if (!event.isTrusted || sending || !signedIn() || !dueNow(now(), store, memory)) return
    sending = true
    void send()
      .catch((cause) => {
        if (cause instanceof ApiError && cause.status === 401) ended()
      })
      .finally(() => {
        sending = false
      })
  }
}
