/** What the overview of /admin/integrations shows, worked out from the lists and the server's status. */
import type { Section, SectionValue, Tally } from './sections'
import type { Status } from './types'

/** Their state comes from the server's settings, so they are listed with those. */
export const SERVER_SECTIONS: readonly SectionValue[] = ['provisioning', 'signals', 'claims']

/**
 * What has something in it, or could not be read, comes first. The rest is offered as a catalogue; a section whose
 * list is not read just to count it is always there.
 */
export function splitSections(
  sections: readonly Section[],
  stateOf: (value: SectionValue) => { data?: Tally; isError: boolean } | undefined,
): { used: Section[]; others: Section[] } {
  const own = sections.filter((section) => !SERVER_SECTIONS.includes(section.value))
  const used = own.filter((section) => {
    const state = stateOf(section.value)
    return Boolean(state && (state.isError || state.data?.total))
  })
  return { used, others: own.filter((section) => !used.includes(section)) }
}

export type ServerFeature = {
  title: string
  protocol: string
  /** Where its records are, when it has a section of its own. */
  tab?: SectionValue
  state: 'on' | 'off' | 'incomplete'
  /** Only what there is something to say about: no zeros, no "off" repeated. */
  details: string[]
}

const stateOf = (enabled: boolean, configured: boolean): ServerFeature['state'] => (!enabled ? 'off' : configured ? 'on' : 'incomplete')
const said = (values: Array<string | false | null | undefined>) => values.filter((value): value is string => Boolean(value))

export function serverFeatures(s: Status, time: (value: string) => string): ServerFeature[] {
  const last = (value: string | null) => value && `마지막 활동 ${time(value)}`
  const out = s.scimOutbound
  const counts = out.operationCounts
  const waiting = counts.pending + counts.in_progress
  const targets = s.scimApplicationTargets
  return [
    {
      title: '계정 보내기',
      protocol: 'SCIM',
      tab: 'provisioning',
      state: stateOf(out.enabled, out.configured),
      details: said([
        out.baseUrlHost,
        targets.configured > 0 && `앱 ${targets.configured}개 연결, ${targets.enabled}개 켜짐`,
        counts.succeeded > 0 && `성공 ${counts.succeeded}`,
        counts.failed > 0 && `실패 ${counts.failed}`,
        waiting > 0 && `대기 ${waiting}`,
        last(out.lastActivityAt),
      ]),
    },
    {
      title: '계정 받기',
      protocol: 'SCIM',
      state: stateOf(s.scimInbound.enabled, s.scimInbound.configured),
      details: said([last(s.scimInbound.lastActivityAt)]),
    },
    {
      title: '보안 이벤트 보내기',
      protocol: 'SSF',
      tab: 'signals',
      state: stateOf(s.ssfSender.enabled, s.ssfSender.configured),
      details: said([s.ssfSender.streamCount > 0 && `받는 시스템 ${s.ssfSender.streamCount}개`, last(s.ssfSender.lastActivityAt)]),
    },
    {
      title: '보안 이벤트 받기',
      protocol: 'SSF',
      tab: 'signals',
      state: stateOf(s.ssfReceiver.enabled, s.ssfReceiver.configured),
      details: said([s.ssfReceiver.streamCount > 0 && `보내는 시스템 ${s.ssfReceiver.streamCount}개`, last(s.ssfReceiver.lastActivityAt)]),
    },
    {
      title: '앱에 보내는 정보',
      protocol: '클레임',
      tab: 'claims',
      state: stateOf(s.claims.accountClaimsEnabled || s.claims.attributeClaimsEnabled, true),
      details: said([
        s.claims.accountClaimsEnabled && '소속 조직',
        s.claims.attributeClaimsEnabled && '속성',
        s.claims.scimAttributeReleaseEnabled && 'SCIM으로 속성 전달',
      ]),
    },
  ]
}
