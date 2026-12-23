import { SamlIdpTab } from './saml-idp-tab'
import { X509Tab } from './x509-tab'
import { AuthServersTab } from './auth-servers-tab'
import { CrossAppTab } from './cross-app-tab'
import { DirectoryRadiusTab } from './directory-radius-tab'
import { OppAgentsTab } from './opp-agents-tab'
import { DevicePostureTab } from './device-posture-tab'
import { HooksWorkflowsTab } from './hooks-workflows-tab'
import { SiemStreamsTab } from './siem-streams-tab'
import { AccessGatewayTab } from './access-gateway-tab'
import { PamTab } from './pam-tab'
import { useQuery } from '@tanstack/react-query'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ApprovalsTab } from './approvals-tab'
import { ClaimsTab } from './claims-tab'
import { IdentityProvidersTab } from './identity-providers-tab'
import { ProvisioningTab } from './provisioning-tab'
import { SignalsTab } from './signals-tab'
import type { Status } from './types'

function State({ on, configured }: { on: boolean; configured: boolean }) {
  if (!on) return <Badge variant="outline">꺼짐</Badge>
  return configured ? <Badge variant="success">사용 중</Badge> : <Badge variant="destructive">설정이 부족함</Badge>
}

function Card({ title, description, on, configured, children }: { title: string; description: string; on: boolean; configured: boolean; children?: React.ReactNode }) {
  return (
    <section className="flex flex-col gap-3 rounded-lg border bg-card p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h3 className="text-sm font-semibold text-ink">{title}</h3>
          <p className="text-[13px] text-ink-2">{description}</p>
        </div>
        <State on={on} configured={configured} />
      </div>
      {children ? <div className="flex flex-col gap-1 text-xs text-ink-3 tabular-nums">{children}</div> : null}
    </section>
  )
}

const OPERATION_STATES: Array<[keyof Status['scimOutbound']['operationCounts'], string]> = [
  ['succeeded', '성공'],
  ['failed', '실패'],
  ['pending', '대기'],
  ['in_progress', '진행 중'],
  ['outcome_unknown', '결과 불명'],
]

function Overview() {
  const query = useQuery({ queryKey: ['admin', 'integrations', 'status'], queryFn: () => apiFetch<Status>('/api/admin/integrations/status') })
  if (query.isPending) return <Skeleton className="h-64 w-full rounded-lg" />
  if (query.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>연동 현황을 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  const s = query.data
  const last = (value: string | null) => (value ? `마지막 활동 ${formatDateTime(value)}` : '활동 기록 없음')
  return (
    <div className="flex flex-col gap-4">
      <Alert>
        <AlertDescription>
          이 기능들은 서버 환경변수로 켜고 설정해요. 이 화면은 지금 상태를 보여 주고, 아래 탭에서 기록과 앱별 정책을 다뤄요. “설정이 부족함”은 값이 빠졌다는 뜻이며 실제 연결이 되는지는 확인하지 않아요.
        </AlertDescription>
      </Alert>
      <div className="grid gap-4 md:grid-cols-2">
        <Card title="사용자 프로비저닝 (SCIM 보내기)" description="이 시스템의 사용자 변경을 외부 시스템에 보내요. 배포 전체에 대상이 하나예요." on={s.scimOutbound.enabled} configured={s.scimOutbound.configured}>
          {s.scimOutbound.baseUrlHost ? <span>대상: {s.scimOutbound.baseUrlHost}</span> : null}
          <span className="flex flex-wrap gap-x-3">
            {OPERATION_STATES.map(([key, label]) => (
              <span key={key}>
                {label} {s.scimOutbound.operationCounts[key]}
              </span>
            ))}
          </span>
          <span>{last(s.scimOutbound.lastActivityAt)}</span>
        </Card>
        <Card title="사용자 프로비저닝 (SCIM 받기)" description="외부 시스템이 이 시스템의 사용자를 만들고 고치게 해요." on={s.scimInbound.enabled} configured={s.scimInbound.configured}>
          <span>{last(s.scimInbound.lastActivityAt)}</span>
        </Card>
        <Card title="보안 이벤트 보내기 (SSF)" description="계정 위험이 바뀌면 연결된 수신자에게 알려요." on={s.ssfSender.enabled} configured={s.ssfSender.configured}>
          <span>스트림 {s.ssfSender.streamCount}개</span>
          <span>{last(s.ssfSender.lastActivityAt)}</span>
        </Card>
        <Card title="보안 이벤트 받기 (SSF)" description="외부에서 보내는 보안 이벤트를 받아요." on={s.ssfReceiver.enabled} configured={s.ssfReceiver.configured}>
          <span>스트림 {s.ssfReceiver.streamCount}개</span>
          <span>{last(s.ssfReceiver.lastActivityAt)}</span>
        </Card>
      </div>
      <section className="flex flex-col gap-3 rounded-lg border bg-card p-5">
        <h3 className="text-sm font-semibold text-ink">토큰에 담는 정보</h3>
        <p className="text-[13px] text-ink-2">앱에 내보내는 토큰과 응답에 어떤 정보를 실을 수 있는지 정하는 서버 스위치예요. 앱마다의 허용 범위는 ‘클레임 발급’ 탭에서 정해요.</p>
        <div className="flex flex-wrap gap-2">
          <Badge variant={s.claims.accountClaimsEnabled ? 'success' : 'outline'}>계정 정보 {s.claims.accountClaimsEnabled ? '켜짐' : '꺼짐'}</Badge>
          <Badge variant={s.claims.attributeClaimsEnabled ? 'success' : 'outline'}>사용자 속성 {s.claims.attributeClaimsEnabled ? '켜짐' : '꺼짐'}</Badge>
          <Badge variant={s.claims.scimAttributeReleaseEnabled ? 'success' : 'outline'}>SCIM으로 속성 전달 {s.claims.scimAttributeReleaseEnabled ? '켜짐' : '꺼짐'}</Badge>
        </div>
        <span className="text-xs text-ink-3">{s.claims.lastPolicyUpdateAt ? `정책 마지막 수정 ${formatDateTime(s.claims.lastPolicyUpdateAt)}` : '저장된 앱별 정책이 없어요.'}</span>
      </section>
    </div>
  )
}

/** The features that connect this system to others: what is on, what has happened, and what each app may be told. */
export function IntegrationsPage() {
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader title="연동" description="외부 로그인과 사용자 동기화, 보안 이벤트 교환, 앱에 내보내는 정보를 관리해요." />
      <Tabs defaultValue="overview" className="gap-6">
        <TabsList className="h-auto flex-wrap">
          <TabsTrigger value="overview">현황</TabsTrigger>
          <TabsTrigger value="identity-providers">외부 OIDC IdP</TabsTrigger>
          <TabsTrigger value="saml-idp">외부 SAML IdP</TabsTrigger>
          <TabsTrigger value="x509">스마트카드 · X.509</TabsTrigger>
          <TabsTrigger value="auth-servers">커스텀 인가 서버</TabsTrigger>
          <TabsTrigger value="cross-app">앱 간 위임 (ID-JAG)</TabsTrigger>
          <TabsTrigger value="directory-radius">AD/LDAP · RADIUS</TabsTrigger>
          <TabsTrigger value="opp-agents">온프레미스 에이전트</TabsTrigger>
          <TabsTrigger value="device-posture">기기 보안 태세</TabsTrigger>
          <TabsTrigger value="hooks-workflows">인라인 훅 · 워크플로</TabsTrigger>
          <TabsTrigger value="siem-streams">SIEM 스트리밍</TabsTrigger>
          <TabsTrigger value="access-gateway">리버스 프록시</TabsTrigger>
          <TabsTrigger value="pam">특권 서버 접근</TabsTrigger>
          <TabsTrigger value="provisioning">프로비저닝 기록</TabsTrigger>
          <TabsTrigger value="signals">보안 이벤트</TabsTrigger>
          <TabsTrigger value="claims">클레임 발급</TabsTrigger>
          <TabsTrigger value="approvals">로그아웃 주소 승인</TabsTrigger>
        </TabsList>
        <TabsContent value="overview"><Overview /></TabsContent>
        <TabsContent value="identity-providers"><IdentityProvidersTab /></TabsContent>
        <TabsContent value="saml-idp"><SamlIdpTab /></TabsContent>
        <TabsContent value="x509"><X509Tab /></TabsContent>
        <TabsContent value="auth-servers"><AuthServersTab /></TabsContent>
        <TabsContent value="cross-app"><CrossAppTab /></TabsContent>
        <TabsContent value="directory-radius"><DirectoryRadiusTab /></TabsContent>
        <TabsContent value="opp-agents"><OppAgentsTab /></TabsContent>
        <TabsContent value="device-posture"><DevicePostureTab /></TabsContent>
        <TabsContent value="hooks-workflows"><HooksWorkflowsTab /></TabsContent>
        <TabsContent value="siem-streams"><SiemStreamsTab /></TabsContent>
        <TabsContent value="access-gateway"><AccessGatewayTab /></TabsContent>
        <TabsContent value="pam"><PamTab /></TabsContent>
        <TabsContent value="provisioning"><ProvisioningTab /></TabsContent>
        <TabsContent value="signals"><SignalsTab /></TabsContent>
        <TabsContent value="claims"><ClaimsTab /></TabsContent>
        <TabsContent value="approvals"><ApprovalsTab /></TabsContent>
      </Tabs>
    </div>
  )
}
