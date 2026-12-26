/** Whether the profile questions are on screen, or it is not yet known that they will not be: other questions wait. */
let asking = false
const listeners = new Set<() => void>()

export const profileAsking = () => asking
export function subscribeProfileAsking(listener: () => void): () => void {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}
export function setProfileAsking(value: boolean): void {
  if (asking === value) return
  asking = value
  listeners.forEach((listener) => listener())
}
