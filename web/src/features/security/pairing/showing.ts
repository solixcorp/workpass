/** Whether this page shows a pairing now: the install and register banners then step aside for its own steps. */
let showing = false
const listeners = new Set<() => void>()

export const pairingShowing = () => showing
export function subscribePairing(listener: () => void): () => void {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}
export function setPairingShowing(value: boolean): void {
  if (showing === value) return
  showing = value
  listeners.forEach((listener) => listener())
}
