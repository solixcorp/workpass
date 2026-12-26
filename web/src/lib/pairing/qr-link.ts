import { readPairingQr } from '../../../../src/mfa/pairing-contract'

/**
 * The QR code on the computer opens `/phone#pair=<id>.<value>` in a phone's browser. The part after # is never sent to a
 * server. An Android browser may finish the pairing itself; its value waits in this tab's session storage while the
 * person signs in, and nowhere longer. An iPhone or iPad cannot: it only learns to scan the code in the app.
 */
type Found = { id: string; qr: string }
const KEY = 'workpass:pair'

let taken: Found | null | undefined

/** What the address carried, once: the fragment is gone from the address bar at once, and asking again gives the same. */
export function takePairingFragment(): Found | null {
  if (taken !== undefined) return taken
  taken = readPairingQr(window.location.hash)
  if (window.location.hash) window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  return taken
}

export function holdPairing(found: Found): void {
  try { sessionStorage.setItem(KEY, `#pair=${found.id}.${found.qr}`) } catch { /* Storage is off: the QR code can be scanned again. */ }
}

export function heldPairing(): Found | null {
  try { return readPairingQr(sessionStorage.getItem(KEY) ?? '') } catch { return null }
}

export function dropPairing(): void {
  taken = null
  try { sessionStorage.removeItem(KEY) } catch { /* Nothing was kept. */ }
}
