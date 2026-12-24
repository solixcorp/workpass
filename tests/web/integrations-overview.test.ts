import { describe, expect, test } from 'bun:test'
import { sectionState, serverFeatures } from '../../web/src/features/integrations/overview'
import type { Tally } from '../../web/src/features/integrations/sections'
import type { Status } from '../../web/src/features/integrations/types'

const tally = (total: number, on = total): { data: Tally; isError: boolean } => ({ data: { total, on, failing: 0 }, isError: false })

const off = { enabled: false, configured: false }
const counts = { pending: 0, in_progress: 0, succeeded: 0, failed: 0, outcome_unknown: 0 }
const quiet = {
  scimOutbound: { ...off, baseUrlHost: null, operationCounts: counts, lastActivityAt: null },
  scimApplicationTargets: { configured: 0, enabled: 0 },
  scimInbound: { ...off, lastActivityAt: null },
  ssfSender: { ...off, streamCount: 0, lastActivityAt: null },
  ssfReceiver: { ...off, streamCount: 0, lastActivityAt: null },
  claims: { accountClaimsEnabled: false, attributeClaimsEnabled: false, scimAttributeReleaseEnabled: false },
} as unknown as Status

describe('features the server switches', () => {
  test('nothing to report means no details, not rows of zeros', () => {
    const features = serverFeatures(quiet, (value) => value)
    expect(features).toHaveLength(5)
    expect(features.every((feature) => feature.state === 'off' && feature.details.length === 0)).toBe(true)
  })

  test('on without what it needs is told apart, and what there is gets said', () => {
    const [out, , sender, , claims] = serverFeatures(
      {
        ...quiet,
        scimOutbound: { enabled: true, configured: false, baseUrlHost: 'hr.example.com', operationCounts: { ...counts, succeeded: 3, pending: 1, in_progress: 1 }, lastActivityAt: 'T' },
        ssfSender: { enabled: true, configured: true, streamCount: 2, lastActivityAt: null },
        claims: { accountClaimsEnabled: false, attributeClaimsEnabled: true, scimAttributeReleaseEnabled: false },
      },
      (value) => value,
    )
    expect(out).toMatchObject({ state: 'incomplete', details: ['hr.example.com', '성공 3', '대기 2', '마지막 활동 T'] })
    expect(sender).toMatchObject({ state: 'on', details: ['받는 시스템 2개'] })
    expect(claims).toMatchObject({ state: 'on', details: ['속성'] })
  })
})

describe('what a card says', () => {
  const none = serverFeatures(quiet, (value) => value)
  test('nothing set up says nothing', () => {
    expect(sectionState('x509', tally(0), none)).toBeNull()
    expect(sectionState('pam', undefined, none)).toBeNull()
    expect(sectionState('signals', undefined, none)).toBeNull()
  })

  test('how much is on, all of it off, failing, or not known', () => {
    expect(sectionState('identity-providers', tally(3, 2), none)?.text).toBe('2개 사용 중')
    expect(sectionState('saml-idp', tally(1, 0), none)?.text).toBe('꺼짐')
    expect(sectionState('siem-streams', { data: { total: 2, on: 2, failing: 1 }, isError: false }, none)).toEqual({ tone: 'warning', text: '오류 1개' })
    expect(sectionState('siem-streams', { isError: true }, none)?.tone).toBe('destructive')
  })

  test('what the server switches: one direction on is on, one lacking a value comes first', () => {
    const some = serverFeatures({ ...quiet, scimInbound: { enabled: true, configured: true, lastActivityAt: null }, ssfSender: { enabled: true, configured: true, streamCount: 0, lastActivityAt: null }, ssfReceiver: { enabled: true, configured: false, streamCount: 0, lastActivityAt: null } }, (value) => value)
    expect(sectionState('provisioning', undefined, some)?.text).toBe('켜짐')
    expect(sectionState('signals', undefined, some)?.text).toBe('설정 부족')
    expect(sectionState('claims', undefined, some)).toBeNull()
  })
})
