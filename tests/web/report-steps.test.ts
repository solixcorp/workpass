import { describe, expect, test } from 'bun:test'
import type { ActivityEvent } from '../../web/src/features/me/activity'
import { appLeft, hasSteps, heldMethods, reportSteps, sessionsLeft, stillThere, type Facts, type Held } from '../../web/src/features/me/report-steps'

const AT = '2026-12-24T08:00:00Z'
const SINCE = '2026-12-24T09:00:00Z'
const LATER = '2026-12-24T09:30:00Z'
const EARLIER = '2026-12-20T00:00:00Z'

const event = (over: Partial<ActivityEvent> = {}): ActivityEvent => ({ id: 'a', at: AT, type: 'x', outcome: 'success', byAdministrator: false, actor: 'self', ...over })
const key: Held = { id: 'k', view: 'passkey', name: '내 패스키', addedAt: AT }
const facts = (over: Partial<Facts> = {}): Facts => ({
  since: SINCE,
  passwordChangedAt: EARLIER,
  sessions: [{ current: true, createdAt: EARLIER }, { current: false, createdAt: EARLIER }],
  held: [key],
  mine: new Set(),
  apps: [],
  secondFactor: { on: true, possible: false },
  ...over,
})
/** `password* sessions`: the steps in order, the done ones with a star. */
const read = (about: ActivityEvent | null, over: Partial<Facts> = {}) => reportSteps(about, facts(over)).map((step) => step.id + (step.done ? '*' : '')).join(' ')

const passkeyAdded = event({ category: 'sign_in_step_added', type: 'authentication.passkey.registration.success_or_failure' })

describe('the steps after a report', () => {
  test('fit what was reported', () => {
    expect(read(null)).toBe('password sessions methods')
    expect(read(event({ category: 'suspicious_sign_in', actor: 'system' }))).toBe('password sessions methods')
    expect(read(event({ category: 'password_changed' }))).toBe('password sessions methods')
    expect(read(passkeyAdded)).toBe('added password sessions methods')
    expect(read(event({ category: 'sign_in_step_added', type: 'mfa.otp.enroll_verified' }))).toBe('methods password sessions')
    expect(read(event({ category: 'sign_in_step_removed', type: 'mfa.two_factor.disable' }), { secondFactor: { on: false, possible: true } })).toBe('password sessions methods second-factor')
    expect(read(event({ category: 'app_access_granted', appName: '메일' }), { apps: [{ clientId: 'c', applicationName: '메일', consentGrantedAt: AT }] })).toBe('app password sessions')
  })

  test('a sign-in made with a passkey asks about the passkeys first', () => {
    expect(read(event({ type: 'login' }), { method: 'passkey' })).toBe('methods password sessions')
    expect(read(event({ type: 'login' }), { method: 'password' })).toBe('password sessions methods')
  })

  test('an administrator’s action never asks for a new password', () => {
    const admin = { byAdministrator: true, actor: 'administrator' as const }
    expect(hasSteps(event({ ...admin, category: 'password_changed' }))).toBe(false)
    expect(read(event({ ...admin, category: 'sign_in_step_added', type: 'mfa.hotp.admin_attach' }), { held: [{ id: 't', view: 'hotp', name: '은색', addedAt: AT }] })).toBe('added')
  })

  test('nothing is asked that cannot be done', () => {
    expect(read(null, { passwordChangedAt: null })).toBe('sessions methods')
    expect(read(event({ category: 'sign_in_step_removed' }), { secondFactor: { on: false, possible: false } })).toBe('password sessions methods')
  })
})

describe('done is what the account says', () => {
  test('a password changed after the report, not before it', () => {
    expect(read(null, { passwordChangedAt: LATER, sessions: [] })).toBe('password* sessions* methods')
    expect(read(null, { passwordChangedAt: EARLIER })).toStartWith('password ')
  })

  test('a sign-in made with the new password is not the stranger’s', () => {
    const later = [{ current: false, createdAt: '2026-12-24T10:00:00Z' }]
    expect(sessionsLeft(facts({ passwordChangedAt: LATER, sessions: later }))).toBe(0)
    expect(sessionsLeft(facts({ sessions: later }))).toBe(1)
    // No password to change: what was there before the report counts.
    expect(sessionsLeft(facts({ passwordChangedAt: null, sessions: later }))).toBe(0)
  })

  test('what was added is gone from the account', () => {
    expect(stillThere(passkeyAdded, [key, { ...key, id: 'own', addedAt: EARLIER }]).map((item) => item.id)).toEqual(['k'])
    expect(read(passkeyAdded, { held: [{ ...key, addedAt: EARLIER }] })).toStartWith('added* ')
    // Without a date it may be the one.
    expect(read(passkeyAdded, { held: [{ ...key, addedAt: null }] })).toStartWith('added ')
  })

  test('a token is known by its name, for it was registered before it was proved', () => {
    const proved = event({ category: 'sign_in_step_added', type: 'mfa.hotp.enroll_verified', detail: 'hotp · 은색' })
    const token = (name: string, addedAt: string): Held => ({ id: name, view: 'hotp', name, addedAt })
    expect(stillThere(proved, [token('은색', EARLIER), token('파란색', AT)]).map((item) => item.id)).toEqual(['은색'])
    expect(stillThere({ ...proved, detail: 'hotp' }, [token('은색', EARLIER), token('파란색', LATER)]).map((item) => item.id)).toEqual(['은색'])
  })

  test('everything registered was called theirs, and what comes after that is asked about again', () => {
    expect(read(null, { mine: new Set(['k']) })).toEndWith('methods*')
    expect(read(null, { mine: new Set(['k']), held: [key, { ...key, id: 'new' }] })).toEndWith('methods')
    expect(read(null, { held: [] })).toEndWith('methods*')
  })

  test('the app has no access any more, or was let in again later', () => {
    const grant = event({ category: 'app_access_granted', appName: '메일' })
    const app = (applicationName: string, consentGrantedAt: string | null) => ({ clientId: applicationName, applicationName, consentGrantedAt })
    expect(appLeft(grant, facts({ apps: [app('위키', AT), app('메일', AT)] }))?.clientId).toBe('메일')
    expect(read(grant, { apps: [app('위키', AT)] })).toStartWith('app* ')
    expect(read(grant, { apps: [app('메일', LATER)] })).toStartWith('app* ')
  })

  test('what could not be read is never done', () => {
    expect(read(null, { passwordChangedAt: undefined, sessions: null, held: null })).toBe('password sessions methods')
    expect(read(event({ category: 'app_access_granted' }), { apps: null })).toStartWith('app ')
  })
})

test('everything that lets somebody in is listed, the newest first', () => {
  const view = { methods: [{ key: 'totp', state: 'enrolled' }], hotpTokens: [{ id: 't', label: '은색', createdAt: EARLIER, verified: true }], backupCodes: { available: true }, disable: { available: true } } as never
  const held = heldMethods({ passkeys: [{ id: 'k', name: null, createdAt: new Date(AT) }], view, devices: [{ id: 'p', label: 'iPhone', createdAt: SINCE }] })
  expect(held.map((item) => [item.id, item.view, item.name])).toEqual([
    ['p', 'push', 'iPhone'],
    ['k', 'passkey', '패스키'],
    ['t', 'hotp', '은색'],
    ['totp', 'totp', '인증 앱'],
  ])
})
