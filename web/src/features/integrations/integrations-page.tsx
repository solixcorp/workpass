import { useSearch } from '@tanstack/react-router'
import { cn } from 'cn'
import { useLayoutEffect, type ComponentType } from 'react'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { useAdminAccess } from '@/lib/use-admin-access'
import { AccessGatewayTab } from './access-gateway-tab'
import { ApprovalsTab } from './approvals-tab'
import { AuthServersTab } from './auth-servers-tab'
import { ClaimsTab } from './claims-tab'
import { CrossAppTab } from './cross-app-tab'
import { DevicePostureTab } from './device-posture-tab'
import { DirectoryRadiusTab } from './directory-radius-tab'
import { HooksWorkflowsTab } from './hooks-workflows-tab'
import { IdentityProvidersTab } from './identity-providers-tab'
import { OppAgentsTab } from './opp-agents-tab'
import { OverviewSection } from './overview-section'
import { PamTab } from './pam-tab'
import { ProvisioningTab } from './provisioning-tab'
import { SamlIdpTab } from './saml-idp-tab'
import { openGroups, openTab, type SectionValue } from './sections'
import { SiemStreamsTab } from './siem-streams-tab'
import { SignalsTab } from './signals-tab'
import { X509Tab } from './x509-tab'
import { TOUCH } from '@/features/portal/touch'

const CONTENT: Record<SectionValue, ComponentType> = {
  'identity-providers': IdentityProvidersTab,
  'saml-idp': SamlIdpTab,
  x509: X509Tab,
  'directory-radius': DirectoryRadiusTab,
  'opp-agents': OppAgentsTab,
  provisioning: ProvisioningTab,
  'auth-servers': AuthServersTab,
  'cross-app': CrossAppTab,
  claims: ClaimsTab,
  approvals: ApprovalsTab,
  'device-posture': DevicePostureTab,
  'access-gateway': AccessGatewayTab,
  pam: PamTab,
  'hooks-workflows': HooksWorkflowsTab,
  'siem-streams': SiemStreamsTab,
  signals: SignalsTab,
}

/** Several features under one heading: the page says what they have in common. The others carry the page's title themselves. */
const SEVERAL: readonly SectionValue[] = ['directory-radius', 'device-posture', 'hooks-workflows']

/**
 * The features that connect this system to others: all of them as cards, or the one in the address (`?tab=`) as a
 * page of its own with the way back.
 */
export function IntegrationsPage() {
  const { can } = useAdminAccess()
  const search = useSearch({ strict: false }) as { tab?: SectionValue }
  const groups = openGroups(can)
  const tab = openTab(search.tab, groups)
  // Same route, another page: it starts at the top like any other.
  useLayoutEffect(() => {
    window.scrollTo(0, 0)
  }, [tab])

  if (tab === 'overview') {
    return (
      <div className={cn('@container mx-auto flex w-full max-w-6xl flex-col gap-8', TOUCH)}>
        <PageHeader title="연동" description="외부 로그인, 사용자 동기화, 보안 도구를 WorkPass에 연결해요." />
        <OverviewSection groups={groups} />
      </div>
    )
  }
  const Content = CONTENT[tab]
  const section = groups.flatMap((group) => group.sections).find((entry) => entry.value === tab)!
  return (
    <div key={tab} className={cn('route-in @container mx-auto flex w-full max-w-5xl flex-col gap-2 pt-6', TOUCH)}>
      <BackLink to="/admin/integrations">연동</BackLink>
      {SEVERAL.includes(tab) ? <PageHeader className="pt-0 pb-6" title={section.label} description={section.description} /> : null}
      <Content />
    </div>
  )
}
