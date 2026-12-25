import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { ListChecksIcon } from 'lucide-react'
import { useLayoutEffect, type ReactNode } from 'react'
import { PageHeader } from '@/components/page'
import { ConnectedAppRows, ConnectedAppsPage } from '@/features/me/connected-apps'
import { enrollmentQuery } from '@/lib/mfa'
import { CheckupPage } from './checkup-page'
import { DevicePage, DeviceRows, DevicesPage, TrustedDevicesPage } from './devices'
import { AccountState, MethodPage, MethodRows } from './methods'
import { LockdownPage, OtherRows, ServersPage } from './others'
import { PushRequests } from './push-requests'
import { RecentActivity } from './recent-activity'
import { LinkRow, Rows } from './row'
import { isMethodView, securityView, type SecurityView } from './views'

/**
 * The security page says how things stand, a short list for each subject. What can be done about one of them is
 * on its own page behind the row (`?view=`, see views.ts).
 */
export function SecurityPage() {
  const { view, id } = securityView(useSearch({ strict: false }))
  const enrollment = useQuery(enrollmentQuery)
  // Same route, another page: it starts at the top like any other.
  useLayoutEffect(() => {
    window.scrollTo(0, 0)
  }, [view, id])

  if (view) return <div key={`${view}:${id}`} className="route-in mx-auto w-full max-w-3xl pt-6">{page(view, id)}</div>
  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="보안" description="계정이 안전한지 보고, 로그인 방법과 기기를 관리해요." />
      {/* What waits for an answer now, how safe the account is, what happened to it, then how and where one signs in. */}
      <PushRequests />
      <Rows>
        <LinkRow icon={ListChecksIcon} title="보안 진단" hint="기기, 활동, 로그인 방법, 연결된 앱을 차례로 확인해요." search={{ view: 'checkup' }} />
      </Rows>
      <AccountState />
      {/* Its links lead to a page that stays shut until the second factor is set up. */}
      {enrollment.data?.mustEnroll ? null : <RecentActivity />}
      <MethodRows />
      <DeviceRows />
      <ConnectedAppRows />
      <OtherRows />
    </div>
  )
}

function page(view: SecurityView, id: string | null): ReactNode {
  if (isMethodView(view)) return <MethodPage view={view} />
  if (view === 'checkup') return <CheckupPage />
  if (view === 'devices') return <DevicesPage />
  if (view === 'device') return <DevicePage id={id} />
  if (view === 'trusted') return <TrustedDevicesPage />
  if (view === 'apps') return <ConnectedAppsPage id={id} />
  if (view === 'servers') return <ServersPage />
  return <LockdownPage />
}
