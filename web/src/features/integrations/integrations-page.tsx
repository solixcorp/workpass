import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { cn } from 'cn'
import type { ComponentType } from 'react'
import { PageHeader } from '@/components/page'
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue } from '@/components/ui/select'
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
import { integrationSearch, openGroups, openTab, type IntegrationTab, type SectionGroup, type SectionValue } from './sections'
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

/**
 * The features that connect this system to others. The section is in the address (`?tab=`), and only that one is
 * mounted. Beside the content there is a list of sections; in a narrow column a select takes its place.
 */
export function IntegrationsPage() {
  const { can } = useAdminAccess()
  const search = useSearch({ strict: false }) as { tab?: SectionValue }
  const groups = openGroups(can)
  const tab = openTab(search.tab, groups)
  const Content = tab === 'overview' ? null : CONTENT[tab]
  // An administrator who may only read the overview has nothing to choose from.
  const choosing = groups.length > 0

  return (
    <div className={cn('@container mx-auto flex w-full max-w-6xl flex-col gap-8', TOUCH)}>
      <PageHeader title="연동" description="외부 로그인, 사용자 동기화, 앱에 보내는 정보, 보안 도구 연결을 관리해요." />
      <div className={cn('flex min-w-0 flex-col gap-6', choosing && '@min-[860px]:flex-row @min-[860px]:gap-10')}>
        {choosing ? (
          <>
            <SectionList groups={groups} tab={tab} />
            <SectionSelect groups={groups} tab={tab} />
          </>
        ) : null}
        <div className="min-w-0 flex-1">{Content ? <Content key={tab} /> : <OverviewSection groups={groups} />}</div>
      </div>
    </div>
  )
}

const LINK =
  'flex shrink-0 items-baseline gap-2 rounded-md px-2.5 py-[3px] text-[13px] leading-5 text-ink outline-none transition-colors duration-(--dur-fast) ease-noon hover:bg-surface-2 focus-visible:shadow-(--focus-ring) aria-[current=page]:bg-surface-2 aria-[current=page]:font-medium'

function SectionList({ groups, tab }: { groups: readonly SectionGroup[]; tab: IntegrationTab }) {
  return (
    <nav aria-label="연동 항목" className="sticky top-[60px] -ml-2.5 hidden max-h-[calc(100svh-76px)] w-56 shrink-0 flex-col gap-2.5 self-start overflow-y-auto @min-[860px]:flex">
      {/* `exact`, or the router would mark the bare address as current for every section. */}
      <Link to="/admin/integrations" search={{}} activeOptions={{ exact: true }} aria-current={tab === 'overview' ? 'page' : undefined} className={LINK}>
        현황
      </Link>
      {groups.map((group) => (
        <div key={group.label} className="flex shrink-0 flex-col">
          <h2 className="px-2.5 pb-0.5 text-xs leading-5 font-medium text-ink-3">{group.label}</h2>
          {group.sections.map((section) => (
            <Link
              key={section.value}
              to="/admin/integrations"
              search={{ tab: section.value }}
              activeOptions={{ exact: true }}
              aria-current={section.value === tab ? 'page' : undefined}
              className={LINK}
            >
              <span className="shrink-0">{section.label}</span>
              <span className="truncate text-xs font-normal text-ink-3">{section.protocol}</span>
            </Link>
          ))}
        </div>
      ))}
    </nav>
  )
}

function SectionSelect({ groups, tab }: { groups: readonly SectionGroup[]; tab: IntegrationTab }) {
  const navigate = useNavigate()
  return (
    <Select value={tab} onValueChange={(value) => void navigate({ to: '/admin/integrations', search: integrationSearch({ tab: value }) })}>
      <SelectTrigger aria-label="연동 항목" className="w-full @min-[860px]:hidden">
        <SelectValue />
      </SelectTrigger>
      <SelectContent position="popper" className="w-(--radix-select-trigger-width)">
        <SelectGroup>
          <SelectItem value="overview">현황</SelectItem>
        </SelectGroup>
        {groups.map((group) => (
          <SelectGroup key={group.label}>
            <SelectLabel>{group.label}</SelectLabel>
            {group.sections.map((section) => (
              <SelectItem key={section.value} value={section.value}>
                {section.label}
                <span className="text-xs font-normal text-ink-3">{section.protocol}</span>
              </SelectItem>
            ))}
          </SelectGroup>
        ))}
      </SelectContent>
    </Select>
  )
}
