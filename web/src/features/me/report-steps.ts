/** What to do after "that was not me", in which order, and which of it is done. Done comes from the account, not from clicks. */
import type { DeviceSession } from '@/features/security/lists'
import { codesBy, codesLabel, isOn } from '@/features/security/method-state'
import type { MethodView } from '@/features/security/views'
import type { EnrollmentView } from '@/lib/mfa'
import type { ActivityEvent } from './activity'

export type StepId = 'app' | 'added' | 'password' | 'sessions' | 'methods' | 'second-factor'
export type Step = { id: StepId; done: boolean }

/** Something registered on the account that lets its holder in. `addedAt` is null where nothing says when. */
export type Held = { id: string; view: MethodView; name: string; addedAt: string | null }

/** `null` (for the password: `undefined`) is what could not be read. Nothing counts as done then. */
export type Facts = {
  /** When they reported it. */
  since: string
  /** `null`: the account has no password. */
  passwordChangedAt: string | null | undefined
  sessions: ReadonlyArray<Pick<DeviceSession, 'current' | 'createdAt'>> | null
  held: readonly Held[] | null
  /** The ids of what they said is theirs, for this report. */
  mine: ReadonlySet<string>
  /** The apps that may use the account. */
  apps: ReadonlyArray<ConnectedApp> | null
  /** Is a second factor on, and could one be set up? */
  secondFactor: { on: boolean; possible: boolean } | null
  /** How a reported sign-in was made. */
  method?: string | null
}

export type ConnectedApp = { clientId: string; applicationName: string; consentGrantedAt: string | null }

type Kind = Extract<MethodView, 'passkey' | 'hotp' | 'push'>

const ADDED: Record<string, Kind> = {
  'authentication.passkey.registration.success_or_failure': 'passkey',
  'mfa.hotp.enroll_verified': 'hotp',
  'mfa.hotp.admin_attach': 'hotp',
  'mfa.push.device.enroll': 'push',
}

/** The kind of thing this activity put on the account. */
export const addedKind = (event: ActivityEvent | null): Kind | null => (event ? (ADDED[event.type] ?? null) : null)

/** The activity is written down in the same request that registers the thing. */
const SAME_TIME = 2 * 60 * 1000

/** What the activity added and is still there. A thing without a date may be the one. */
export function stillThere(event: ActivityEvent | null, held: readonly Held[]): Held[] {
  const kind = addedKind(event)
  if (!event || !kind) return []
  if (event.type === 'mfa.hotp.enroll_verified') {
    // A token is registered first and proved later: its name tells it, or else that it was there by then.
    const name = event.detail?.split(' · ').slice(1).join(' · ')
    return held.filter((item) => item.view === kind && (name ? item.name.trim() === name : !item.addedAt || Date.parse(item.addedAt) <= Date.parse(event.at)))
  }
  return held.filter((item) => item.view === kind && (!item.addedAt || Math.abs(Date.parse(item.addedAt) - Date.parse(event.at)) <= SAME_TIME))
}

export const passwordChanged = ({ passwordChangedAt, since }: Pick<Facts, 'passwordChangedAt' | 'since'>) => Boolean(passwordChangedAt) && Date.parse(passwordChangedAt!) > Date.parse(since)

/**
 * The other sign-ins that may be the stranger's. A password change ends all of them on the server, so a later one was
 * made with the new password. Without a password, those from before the report count: nothing else could ever settle it.
 */
export function sessionsLeft(facts: Pick<Facts, 'passwordChangedAt' | 'since' | 'sessions'>): number | null {
  if (!facts.sessions) return null
  const until = passwordChanged(facts) ? Date.parse(facts.passwordChangedAt!) : facts.passwordChangedAt === null ? Date.parse(facts.since) : Number.POSITIVE_INFINITY
  return facts.sessions.filter((session) => !session.current && Date.parse(session.createdAt) <= until).length
}

/** The app the reported access was given to, while it still has it. Allowed again after the report, it is their own doing. */
export function appLeft(event: ActivityEvent | null, { apps, since }: Pick<Facts, 'apps' | 'since'>): ConnectedApp | null {
  return apps?.find((app) => (!event?.appName || app.applicationName === event.appName) && !(app.consentGrantedAt && Date.parse(app.consentGrantedAt) > Date.parse(since))) ?? null
}

export const isAdministrators = (event: ActivityEvent) => event.byAdministrator || event.actor === 'administrator'

function order(event: ActivityEvent | null, method: string | null | undefined): StepId[] {
  const added = addedKind(event)
  const category = event?.category
  const app: StepId[] = category === 'app_access_granted' ? ['app'] : []
  // The administrator did it, so nobody has their password. Only what was put on the account can be looked at.
  if (event && isAdministrators(event)) return added ? ['added'] : app
  if (app.length) return [...app, 'password', 'sessions']
  if (added) return ['added', 'password', 'sessions', 'methods']
  // Somebody can come in with something registered here: a new password alone does not keep them out.
  if (method === 'passkey' || category === 'sign_in_step_added') return ['methods', 'password', 'sessions']
  if (category === 'sign_in_step_removed') return ['password', 'sessions', 'methods', 'second-factor']
  return ['password', 'sessions', 'methods']
}

/** An administrator's own action leaves nothing for the person to do. */
export const hasSteps = (event: ActivityEvent) => order(event, null).length > 0

/** `event` is null for a report that names no activity, or one that is not in the list. */
export function reportSteps(event: ActivityEvent | null, facts: Facts): Step[] {
  const { held, secondFactor } = facts
  const done: Record<StepId, boolean> = {
    app: facts.apps !== null && appLeft(event, facts) === null,
    added: held !== null && stillThere(event, held).length === 0,
    password: passwordChanged(facts),
    sessions: sessionsLeft(facts) === 0,
    methods: held !== null && held.every((item) => facts.mine.has(item.id)),
    'second-factor': Boolean(secondFactor?.on),
  }
  return order(event, facts.method)
    .filter((id) => (id === 'password' ? facts.passwordChangedAt !== null : id === 'second-factor' ? !secondFactor || secondFactor.on || secondFactor.possible : true))
    .map((id) => ({ id, done: done[id] }))
}

type Dated = { id: string; createdAt?: string | Date | null }

/** Everything registered, the newest first; what has no date last. */
export function heldMethods({ passkeys, view, devices }: { passkeys: ReadonlyArray<Dated & { name?: string | null }>; view: Pick<EnrollmentView, 'methods' | 'hotpTokens' | 'backupCodes' | 'disable'>; devices: ReadonlyArray<Dated & { label: string }> }): Held[] {
  const at = (value: Dated['createdAt']) => (value ? new Date(value).toISOString() : null)
  const held: Held[] = [
    ...passkeys.map((key): Held => ({ id: key.id, view: 'passkey', name: key.name || '패스키', addedAt: at(key.createdAt) })),
    ...view.hotpTokens.map((token): Held => ({ id: token.id, view: 'hotp', name: token.label, addedAt: at(token.createdAt) })),
    ...devices.map((device): Held => ({ id: device.id, view: 'push', name: device.label, addedAt: at(device.createdAt) })),
    ...(isOn(view, 'totp') ? [{ id: 'totp', view: 'totp', name: '인증 앱', addedAt: null } as const] : []),
    ...(isOn(view, 'otp') ? [{ id: `otp:${codesBy(view)}`, view: codesBy(view) === 'sms' ? 'sms' : 'otp', name: codesLabel(codesBy(view)), addedAt: null } as const] : []),
  ]
  return held.sort((a, b) => (b.addedAt ?? '').localeCompare(a.addedAt ?? ''))
}

/** Their word that what is registered is theirs. The server has no place for it, so it is kept in this browser. */
const key = (report: string) => `workpass:own-methods:${report}`

export function readMine(report: string): ReadonlySet<string> {
  try {
    const ids: unknown = JSON.parse(localStorage.getItem(key(report)) ?? '[]')
    return new Set(Array.isArray(ids) ? ids.filter((id): id is string => typeof id === 'string') : [])
  } catch {
    return new Set()
  }
}

export function writeMine(report: string, ids: readonly string[]): void {
  try {
    localStorage.setItem(key(report), JSON.stringify(ids))
  } catch {
    // Not kept: they are asked again next time.
  }
}
