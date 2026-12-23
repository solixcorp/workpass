/**
 * Real accounts of the development server, for the panel's "채우기". They come from a small server the
 * developer runs beside it (DEBUG_HELPER_URL in vite.config.ts), so no password is written in this repository:
 *
 *   GET  /__debug/accounts  -> { accounts: DebugAccount[] }
 *   GET  /__debug/codes     -> { codes: [{ to, code, at }] }, latest last
 *   POST /__debug/reset     -> forgets the counted tries
 */
export type DebugAccount = {
  email: string
  password: string
  note: string
  /** The authenticator app's key, in base32. */
  totp?: string
  phone?: string
}

async function ask<T>(path: string, init?: RequestInit): Promise<T | null> {
  try {
    const response = await fetch(`/__debug/${path}`, init)
    // Without the helper the development server answers with the page itself.
    return response.ok && response.headers.get('content-type')?.includes('json') ? ((await response.json()) as T) : null
  } catch {
    return null
  }
}

export const readAccounts = async () => (await ask<{ accounts: DebugAccount[] }>('accounts'))?.accounts ?? []
export const resetTries = async () => (await ask<{ ok: boolean }>('reset', { method: 'POST' }))?.ok === true

/** The code sent to the address last, when it can still be used. */
export async function lastCode(email: string, now = Date.now()): Promise<string | null> {
  const codes = (await ask<{ codes: { to: string; code: string; at: number }[] }>('codes'))?.codes ?? []
  return codes.filter((entry) => entry.to === email && now - entry.at < 3 * 60_000).at(-1)?.code ?? null
}

/** The authenticator app's code at this moment (RFC 6238). */
export async function totp(key: string, now = Date.now()): Promise<string> {
  let bits = ''
  for (const letter of key.toUpperCase().replace(/=+$/, '')) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(letter).toString(2).padStart(5, '0')
  const secret = Uint8Array.from(bits.match(/.{8}/g) ?? [], (byte) => Number.parseInt(byte, 2))
  const message = new DataView(new ArrayBuffer(8))
  message.setBigUint64(0, BigInt(Math.floor(now / 30_000)))
  const mac = new DataView(await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']), message.buffer))
  return String((mac.getUint32(mac.getUint8(19) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}
