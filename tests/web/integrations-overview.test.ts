import { describe, expect, test } from 'bun:test'
import { serverFeatures, splitSections } from '../../web/src/features/integrations/overview'
import { SECTION_GROUPS, type Section, type SectionValue, type Tally } from '../../web/src/features/integrations/sections'
import type { Status } from '../../web/src/features/integrations/types'

const sections: Section[] = SECTION_GROUPS.flatMap((group): readonly Section[] => group.sections)
const tally = (total: number, on = total): { data: Tally; isError: boolean } => ({ data: { total, on, failing: 0 }, isError: false })

describe('what is shown first', () => {
  test('what has something in it, switched off too, or could not be read', () => {
    const state: Partial<Record<SectionValue, { data?: Tally; isError: boolean }>> = {
      'identity-providers': tally(2),
      'saml-idp': tally(1, 0),
      x509: tally(0),
      'siem-streams': { isError: true },
    }
    const { used, others } = splitSections(sections, (value) => state[value])
    expect(used.map((section) => section.value)).toEqual(['identity-providers', 'saml-idp', 'siem-streams'])
    const rest = others.map((section) => section.value as string)
    expect(rest).toContain('x509')
    expect(rest).toContain('pam')
    // Those the server switches are listed with their state instead.
    expect(rest).not.toContain('claims')
    expect(used.length + others.length).toBe(sections.length - 3)
  })
})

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
