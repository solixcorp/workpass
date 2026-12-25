import type { MfaMethodKey } from '@/lib/mfa'

/**
 * The pages behind the security page. They share its address (`/security?view=…`): it is the one address
 * somebody who still has to set up a second factor may open, and setting it up happens on one of them.
 */
export type MethodView = MfaMethodKey | 'sms' | 'passkey' | 'password' | 'push'
export type SecurityView = MethodView | 'devices' | 'device' | 'trusted' | 'apps' | 'servers' | 'lockdown' | 'checkup'

export const METHOD_VIEWS: readonly MethodView[] = ['passkey', 'password', 'totp', 'sms', 'otp', 'hotp', 'duo', 'push']
const VIEWS: readonly SecurityView[] = [...METHOD_VIEWS, 'devices', 'device', 'trusted', 'apps', 'servers', 'lockdown', 'checkup']

/** The page in the address, and which one of its kind. Anything unknown is the security page itself. */
export function securityView(search: Record<string, unknown>): { view: SecurityView | null; id: string | null } {
  const view = VIEWS.find((entry) => entry === search.view) ?? null
  return { view, id: typeof search.id === 'string' ? search.id : null }
}

export const isMethodView = (view: SecurityView | null): view is MethodView => METHOD_VIEWS.some((entry) => entry === view)
