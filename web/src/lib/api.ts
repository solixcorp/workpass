import { ADMIN_REAUTH_TEXT, isAdminReauth, noticeAdminReauth } from './admin-reauth'

export class ApiError extends Error {
  readonly status: number
  readonly body: unknown
  /** The code an administrator can look this answer up with, when the server sent one. */
  readonly trace: string | null
  /** Seconds the server asks to wait before the next try. */
  readonly retryAfter: number | null

  get codeLocked(): boolean {
    return this.status === 429 && (this.body as { code?: unknown } | null)?.code === 'code_locked'
  }

  constructor(status: number, message: string, body: unknown, headers?: Headers) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.body = body
    this.trace = headers ? traceOf(headers) : null
    this.retryAfter = headers ? retryAfterOf(headers) : null
  }
}

/** A sign-in refused because the browser could not be told from a program (src/security/unidentified-client.ts). */
export function clientUnidentified(cause: unknown): boolean {
  return cause instanceof ApiError && cause.status === 403 && (cause.body as { code?: unknown } | null)?.code === 'client_unidentified'
}

/** The request never got an answer: no connection, or it broke on the way. */
export class NetworkError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : 'Network request failed', { cause })
    this.name = 'NetworkError'
  }
}

/** WorkPass's own trace code, or the id Cloudflare gives every request that reached it. */
export function traceOf(headers: Headers): string | null {
  return headers.get('X-Trace-Id') || headers.get('cf-ray') || null
}

function retryAfterOf(headers: Headers): number | null {
  const seconds = Number(headers.get('Retry-After') ?? '')
  return Number.isFinite(seconds) && seconds > 0 ? Math.min(Math.ceil(seconds), 3600) : null
}

/** The server's words when it ends a session itself (src/security/session-geo-binding.ts). Any address can answer so. */
const SESSION_MOVED = 'Session was terminated because the network or location changed'
type SessionEnd = 'moved' | 'challenge_terminated' | 'too_many_misses' | 'ended'
let whenEnded: (reason: SessionEnd) => void = () => undefined

/** What to do about it. The router sets this: it knows the page and the way to the sign-in. */
export function onSessionEnded(run: (reason: SessionEnd) => void): void {
  whenEnded = run
}

/** The server answered that this sign-in is over. */
export function sessionEnded(): void {
  whenEnded('ended')
}

/** Every refused answer passes here, also of requests that do not use `apiFetch`. The server says it only once. */
export function noticeRefusal(status: number, body: unknown): void {
  noticeAdminReauth(status, body)
  if (status === 401 && (body as { error?: unknown } | null)?.error === SESSION_MOVED) whenEnded('moved')
  if (status === 429 && (body as { code?: unknown } | null)?.code === 'challenge_terminated') whenEnded('challenge_terminated')
  if (status === 401 && (body as { code?: unknown } | null)?.code === 'too_many_misses') whenEnded('too_many_misses')
}

function errorMessage(body: unknown, status: number): string {
  if (isAdminReauth(status, body)) return ADMIN_REAUTH_TEXT
  if (body && typeof body === 'object') {
    const { error, message, errorSummary } = body as {
      error?: unknown
      message?: unknown
      errorSummary?: unknown
    }
    if (typeof errorSummary === 'string' && errorSummary) return errorSummary
    if (typeof message === 'string' && message) return message
    if (typeof error === 'string' && error) return error
  }
  return `Request failed (${status})`
}

/**
 * Same-origin JSON request to the backend Worker. Mutating requests carry the
 * browser Origin header automatically, which the backend's exact-origin checks
 * require; credentials stay in the HttpOnly session cookie.
 */
export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  let response: Response
  let text: string
  try {
    response = await fetch(path, { ...init, headers, credentials: 'same-origin' })
    text = await response.text()
  } catch (error) {
    throw error instanceof DOMException && error.name === 'AbortError' ? error : new NetworkError(error)
  }
  let body: unknown = null
  if (text) {
    try {
      body = JSON.parse(text)
    } catch {
      body = text
    }
  }
  if (!response.ok) {
    noticeRefusal(response.status, body)
    throw new ApiError(response.status, errorMessage(body, response.status), body, response.headers)
  }
  return body as T
}
