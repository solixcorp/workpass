import { useEffect, useState, useSyncExternalStore } from 'react'
import { Attempts, type AttemptState } from '@/lib/attempt'

/** The attempts of a screen, with its state. Leaving the screen gives up whatever is running. */
export function useAttempts(): [AttemptState, Attempts] {
  const [attempts] = useState(() => new Attempts())
  const state = useSyncExternalStore(attempts.subscribe, attempts.snapshot)
  useEffect(() => () => attempts.dispose(), [attempts])
  return [state, attempts]
}
