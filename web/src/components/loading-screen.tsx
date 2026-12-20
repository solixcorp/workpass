import { AuthWait } from '@/components/auth-shell'

/** Shown while a route loads: the pure page, and a spinner only if the wait takes a moment. */
export function LoadingScreen() {
  return <AuthWait />
}
