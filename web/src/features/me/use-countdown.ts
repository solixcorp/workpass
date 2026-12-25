import { useEffect, useState } from 'react'

/** Seconds left of a wait the server asked for. Counted from the clock, so a tab in the background does not lag. */
export function useCountdown(): [number, (seconds: number) => void] {
  const [until, setUntil] = useState(0)
  const [now, setNow] = useState(() => Date.now())
  const left = Math.max(0, Math.ceil((until - now) / 1000))
  useEffect(() => {
    if (!left) return
    const timer = setTimeout(() => setNow(Date.now()), 500)
    return () => clearTimeout(timer)
  }, [left, now])
  return [left, (seconds) => {
    const start = Date.now()
    setNow(start)
    setUntil(start + seconds * 1000)
  }]
}
