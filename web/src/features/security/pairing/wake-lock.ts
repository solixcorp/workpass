import { useEffect } from 'react'

/** Keeps the screen on while `active`, where the browser can. The browser lets go when the page is hidden: asked again on return. */
export function useWakeLock(active: boolean): void {
  useEffect(() => {
    const wake = (navigator as Navigator & { wakeLock?: { request(type: 'screen'): Promise<{ release(): Promise<void> }> } }).wakeLock
    if (!active || !wake) return
    let held: { release(): Promise<void> } | null = null
    let live = true
    const ask = () => {
      if (document.hidden) return
      void wake.request('screen').then((lock) => {
        if (live) held = lock
        else void lock.release().catch(() => undefined)
      }).catch(() => undefined)
    }
    ask()
    document.addEventListener('visibilitychange', ask)
    return () => {
      live = false
      document.removeEventListener('visibilitychange', ask)
      void held?.release().catch(() => undefined)
    }
  }, [active])
}
