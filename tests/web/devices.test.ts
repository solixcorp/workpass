import { describe, expect, test } from 'bun:test'
import type { DeviceSession, SignedOutDevice } from '../../web/src/features/security/lists'
import { appsText, devicesOf, deviceWarning, findDevice, firstFew, fullPlace, kindOf, kindsOf } from '../../web/src/features/security/sessions'

const NOW = Date.parse('2026-12-24T00:00:00Z')
const SEOUL = { city: 'Seoul', region: 'Seoul', country: 'KR' }

const session = (id: string, over: Partial<DeviceSession> = {}, trust: Partial<DeviceSession['trust']> = {}): DeviceSession => ({
  id,
  loginId: `login-${id}`,
  os: 'Mac OS X',
  network: null,
  riskReasons: [],
  firstSeenAt: '2026-12-01T00:00:00Z',
  apps: [],
  createdAt: '2026-12-01T00:00:00Z',
  updatedAt: '2026-12-20T00:00:00Z',
  expiresAt: '2027-01-30T00:00:00Z',
  current: false,
  ipAddress: '203.0.113.1',
  userAgent: null,
  label: 'Mac OS X Chrome',
  location: SEOUL,
  trust: { level: 'normal', score: 80, observedAt: null, trusted: false, canTrust: false, ...trust },
  ...over,
})
const gone = (id: string, over: Partial<SignedOutDevice> = {}): SignedOutDevice => ({
  id,
  loginId: id,
  os: 'iOS',
  label: 'iOS Safari',
  lastAt: '2026-12-10T00:00:00Z',
  firstSeenAt: '2026-12-02T00:00:00Z',
  ipAddress: '198.51.100.1',
  location: { city: null, region: null, country: null },
  network: null,
  riskReasons: [],
  trust: { level: 'risky', score: 10 },
  ...over,
})

describe('the devices of an account', () => {
  test('several sign-ins of one browser and place are one device, found by any of them', () => {
    const devices = devicesOf({
      sessions: [session('old', { updatedAt: '2026-12-11T00:00:00Z', firstSeenAt: '2026-11-01T00:00:00Z', apps: ['Wiki', 'Mail'] }), session('new', { apps: ['Mail'] })],
      signedOut: [gone('left')],
    })
    expect(devices.map((device) => [device.id, device.kind, device.place, device.group?.sessions.length])).toEqual([
      ['new', 'mac', 'Seoul, 대한민국', 2],
      ['left', 'ios', '198.51.100.1', undefined],
    ])
    expect(devices[0]).toMatchObject({ firstSeenAt: '2026-11-01T00:00:00Z', apps: ['Mail', 'Wiki'] })
    expect(findDevice(devices, 'old')).toBe(devices[0]!)
    expect(findDevice(devices, 'left')).toBe(devices[1]!)
    expect(findDevice(devices, 'nowhere')).toBeNull()
    expect(findDevice(devices, null)).toBeNull()
  })

  test('by kind, the one in use first; in a kind this device, then what has a risk, signed out last', () => {
    const kinds = kindsOf(
      devicesOf({
        sessions: [
          session('win', { os: 'Windows', label: 'Windows Edge', updatedAt: '2026-12-23T00:00:00Z' }),
          session('fine', { label: 'Mac OS X Safari' }),
          session('bad', { updatedAt: '2026-12-02T00:00:00Z' }, { level: 'risky' }),
          session('here', { current: true }),
        ],
        signedOut: [gone('mac', { os: 'Mac OS X', lastAt: '2026-12-23T00:00:00Z' }), gone('phone')],
      }),
    )
    expect(kinds.map((kind) => [kind.name, kind.devices.map((device) => device.id), kind.signIns, kind.current, kind.risky])).toEqual([
      ['Mac', ['here', 'bad', 'fine', 'mac'], 3, true, 1],
      ['Windows', ['win'], 1, false, 0],
      ['iPhone·iPad', ['phone'], 0, false, 0],
    ])
    expect(kindOf('알 수 없는 기기')).toBe('other')
  })

  test('a warning only for a risk or for more than 30 days unused, never for one that is signed out', () => {
    const warn = (over: Partial<DeviceSession>, level: DeviceSession['trust']['level'] = 'normal') => deviceWarning(devicesOf({ sessions: [session('a', over, { level })], signedOut: [] })[0]!, NOW)
    expect(warn({})).toBeNull()
    expect(warn({ updatedAt: '2026-11-24T00:00:00Z' })).toBeNull()
    expect(warn({ updatedAt: '2026-11-13T00:00:00Z' })).toEqual({ tone: 'warn', text: '41일 동안 쓰지 않았어요' })
    expect(warn({ updatedAt: '2026-11-13T00:00:00Z', current: true })).toBeNull()
    expect(warn({ updatedAt: '2026-11-13T00:00:00Z' }, 'risky')).toEqual({ tone: 'danger', text: '위험 신호가 있었어요 · 41일 동안 쓰지 않았어요' })
    expect(warn({}, 'review')?.tone).toBe('warn')
    expect(deviceWarning(devicesOf({ sessions: [], signedOut: [gone('a')] })[0]!, NOW)).toBeNull()
  })

  test('short texts', () => {
    expect(appsText(['Mail'])).toBe('Mail')
    expect(appsText(['A', 'B', 'C', 'D'])).toBe('A, B +2')
    expect(firstFew([1, 2, 3, 4, 5], 4)).toHaveLength(5)
    expect(firstFew([1, 2, 3, 4, 5, 6], 4)).toHaveLength(4)
    expect(fullPlace(SEOUL)).toBe('Seoul, 대한민국')
    expect(fullPlace({ city: 'Goyang-si', region: 'Gyeonggi-do', country: 'KR' })).toBe('Goyang-si, Gyeonggi-do, 대한민국')
    expect(fullPlace(null)).toBe('')
  })
})
