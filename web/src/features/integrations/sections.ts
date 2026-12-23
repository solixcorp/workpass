/**
 * The sections of /admin/integrations: how they are grouped, what they are called, and the list each one opens with.
 * A role may open a section when the server would answer that list, so the address, the navigation and the overview
 * all follow the same rule.
 */
export const SECTION_GROUPS = [
  {
    label: '외부 로그인',
    sections: [
      { value: 'identity-providers', label: '외부 계정 로그인', protocol: 'OIDC', path: 'identity-providers', description: 'Google, Microsoft, Okta 같은 외부 계정으로 로그인하게 해요.' },
      { value: 'saml-idp', label: '외부 계정 로그인', protocol: 'SAML', path: 'saml-identity-providers', description: 'SAML을 쓰는 다른 회사나 기존 로그인 시스템의 계정을 받아요.' },
      { value: 'x509', label: '스마트카드 로그인', protocol: 'X.509', path: 'x509-trust-anchors', description: '사원증이나 보안 카드의 인증서로 로그인하게 해요.' },
    ],
  },
  {
    label: '사용자 동기화',
    sections: [
      { value: 'directory-radius', label: '사내 디렉터리와 VPN', protocol: 'LDAP, RADIUS', path: 'directory-connectors', description: '사내 AD나 LDAP의 계정을 쓰고, VPN과 Wi-Fi 로그인을 받아요.' },
      { value: 'opp-agents', label: '사내 서버 에이전트', protocol: 'OPP', path: 'opp-agents', description: '밖에서 닿지 않는 사내 시스템에 계정을 만들고 고쳐요.' },
      { value: 'provisioning', label: '계정 전달 기록', protocol: 'SCIM', path: 'scim-operations', description: '어떤 사용자를 외부 앱에 보냈고 어떻게 됐는지 봐요.' },
    ],
  },
  {
    label: '토큰과 앱 위임',
    sections: [
      { value: 'auth-servers', label: 'API 인가 서버', protocol: 'OAuth', path: 'authorization-servers', description: '회사 API마다 토큰의 대상과 권한 범위를 따로 정해요.' },
      { value: 'cross-app', label: '앱 간 위임', protocol: 'ID-JAG', path: 'cross-app-grants', description: '한 앱이 사용자를 대신해 다른 앱의 API를 쓰게 해요.' },
      { value: 'claims', label: '앱에 보내는 정보', protocol: '클레임', path: 'claim-release-policies', description: '앱마다 사용자에 대해 무엇을 알려 줄지 정해요.' },
      { value: 'approvals', label: '로그아웃 주소 승인', protocol: 'OIDC', path: 'oidc-logout-approvals', description: '로그아웃을 알려 줄 수 있는 앱 주소를 정해요.' },
    ],
  },
  {
    label: '접근 보호',
    sections: [
      { value: 'device-posture', label: '기기 보안 상태', protocol: 'EDR, MDM', path: 'device-posture-providers', description: '관리되고 암호화된 기기에서만 앱을 열게 해요.' },
      { value: 'access-gateway', label: '기존 웹 앱 보호', protocol: '프록시', path: 'access-gateway-apps', description: '로그인 기능이 없는 웹 앱 앞에서 사용자를 확인해요.' },
      { value: 'pam', label: '서버 접속 권한', protocol: 'SSH', path: 'pam/targets', description: '서버에 들어갈 수 있는 사람과 시간을 정해요.' },
    ],
  },
  {
    label: '자동화와 보안 이벤트',
    sections: [
      { value: 'hooks-workflows', label: '자동화', protocol: '훅, 워크플로', path: 'inline-hooks', description: '로그인이나 가입 때 외부 시스템을 부르거나 정해 둔 일을 해요.' },
      { value: 'siem-streams', label: '감사 로그 내보내기', protocol: 'SIEM', path: 'siem-streams', description: 'Splunk, Datadog, Sentinel 같은 보안 관제 도구로 로그를 보내요.' },
      { value: 'signals', label: '보안 이벤트 교환', protocol: 'SSF', path: 'ssf/streams', description: '계정 위험이 바뀌면 다른 시스템과 서로 알려요.' },
    ],
  },
] as const

export type Section = (typeof SECTION_GROUPS)[number]['sections'][number]
export type SectionValue = Section['value']
export type IntegrationTab = 'overview' | SectionValue
export type SectionGroup = { label: string; sections: readonly Section[] }

const SECTIONS: readonly Section[] = SECTION_GROUPS.flatMap((group): readonly Section[] => group.sections)

export const sectionEndpoint = (section: Section) => `/api/admin/${section.path}`

/** `?tab=` as it came in the address: only a section there is, nothing for the overview or anything unknown. */
export function integrationSearch(search: Record<string, unknown>): { tab?: SectionValue } {
  const found = SECTIONS.find((section) => section.value === search.tab)
  return found ? { tab: found.value } : {}
}

type Can = (method: 'GET', path: string) => boolean

/** The groups with the sections this administrator may open; a group with none is left out. */
export function openGroups(can: Can): SectionGroup[] {
  return SECTION_GROUPS.map((group) => ({
    label: group.label,
    sections: (group.sections as readonly Section[]).filter((section) => can('GET', sectionEndpoint(section))),
  })).filter((group) => group.sections.length > 0)
}

/** The section to show: the one asked for, or the overview when this administrator may not open it. */
export function openTab(tab: SectionValue | undefined, groups: readonly SectionGroup[]): IntegrationTab {
  return tab && groups.some((group) => group.sections.some((section) => section.value === tab)) ? tab : 'overview'
}

/**
 * What the overview reads to say how many entries of a section are on. The server access list is missing on purpose:
 * reading it is itself written to the audit log.
 */
export const SUMMARY_PATHS: Partial<Record<SectionValue, readonly string[]>> = {
  'identity-providers': ['identity-providers'],
  'saml-idp': ['saml-identity-providers'],
  x509: ['x509-trust-anchors'],
  'directory-radius': ['directory-connectors', 'radius-clients'],
  'opp-agents': ['opp-agents'],
  'auth-servers': ['authorization-servers'],
  'cross-app': ['cross-app-grants'],
  approvals: ['oidc-logout-approvals'],
  'device-posture': ['device-posture-providers'],
  'access-gateway': ['access-gateway-apps'],
  'hooks-workflows': ['inline-hooks', 'workflows'],
  'siem-streams': ['siem-streams'],
}

export type Tally = { total: number; on: number; failing: number }

/** Counts the entries of list answers (`{ providers: [...] }`). One without an on/off state counts as on. */
export function countItems(answers: readonly unknown[]): Tally {
  const items = answers.flatMap((answer) => Object.values((answer ?? {}) as Record<string, unknown>).filter(Array.isArray).flat()) as Array<Record<string, unknown>>
  const on = items.filter((item) => !('enabled' in item) || Boolean(item.enabled))
  return { total: items.length, on: on.length, failing: on.filter((item) => typeof item.last_error === 'string' && item.last_error !== '').length }
}
