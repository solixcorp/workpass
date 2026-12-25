import { PAIRING_TTL_MS, pairingId, pairingKey } from '../../../../src/mfa/pairing-contract'

const TAB_KEY = 'workpass.pairing-link'
export const PAIRING_PATH = '/security?view=push'
export type PairingLink = { id: string; key: string }
type LinkStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

export function pairingLink({ id, key }: PairingLink, origin = window.location.origin): string {
  const url = new URL(PAIRING_PATH, origin)
  url.searchParams.set('key', key)
  url.searchParams.set('sid', id)
  return url.toString()
}

let inMemory: (PairingLink & { expiresAt: number }) | null = null

/** The initial QR URL is replaced before the router or login flow can forward it. */
export function capturePairingLink(href: string, history: Pick<History, 'replaceState' | 'state'>, storage?: LinkStorage): boolean {
  const url = new URL(href)
  if (url.pathname !== '/security' || url.searchParams.get('view') !== 'push' ||
    (!url.searchParams.has('key') && !url.searchParams.has('sid'))) return false
  const id = url.searchParams.get('sid') ?? '', key = url.searchParams.get('key') ?? ''
  inMemory = pairingId.test(id) && pairingKey.test(key) ? { id, key, expiresAt: Date.now() + PAIRING_TTL_MS } : null
  try {
    const tab = storage ?? window.sessionStorage
    if (inMemory) tab.setItem(TAB_KEY, JSON.stringify(inMemory))
    else tab.removeItem(TAB_KEY)
  } catch { /* The link can still be joined in this document. */ }
  url.searchParams.delete('key')
  url.searchParams.delete('sid')
  history.replaceState(history.state, '', `${url.pathname}${url.search}${url.hash}`)
  return true
}

export function heldPairingLink(): PairingLink | null {
  try { inMemory ??= JSON.parse(window.sessionStorage.getItem(TAB_KEY) ?? 'null') } catch { /* Try the in-memory link. */ }
  if (inMemory && inMemory.expiresAt > Date.now() && pairingId.test(inMemory.id) && pairingKey.test(inMemory.key)) {
    return { id: inMemory.id, key: inMemory.key }
  }
  if (inMemory) dropPairingLink()
  return null
}

export function dropPairingLink(): void {
  inMemory = null
  try { window.sessionStorage.removeItem(TAB_KEY) } catch { /* The URL was already scrubbed. */ }
}

if (typeof window !== 'undefined') capturePairingLink(window.location.href, window.history)
