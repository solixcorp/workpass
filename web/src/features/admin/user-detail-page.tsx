import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import { LinkIcon } from 'lucide-react'
import { useState } from 'react'
import { BackLink } from '@/components/back-link'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { clearPicks } from '@/lib/selection'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { useAdminAccess } from '@/lib/use-admin-access'
import { TOUCH } from '@/features/portal/touch'
import { useUrlValue, type PersonDetail } from './people-data'
import { RoleBadges, StateBadge } from './user-badges'
import { ActivationLinkDialog } from './activation-link-dialog'
import { UserActions } from './user-actions'
import { Day } from './list-parts'
import { AppSessions } from './user-detail/app-sessions'
import { ApplicationsTab, GroupsTab } from './user-detail/apps-groups'
import { AuthenticatorsTab, DevicesTab } from './user-detail/devices-auth'
import { ProfileTab } from './user-detail/profile-tab'
import { LogsTab, RolesTab } from './user-detail/roles-logs'
import { Loading, useUserData } from './user-detail/shared'

const TABS = [
  { value: 'apps', label: '앱' },
  { value: 'groups', label: '그룹' },
  { value: 'authenticators', label: '인증 수단', short: '인증' },
  { value: 'devices', label: '기기' },
  { value: 'profile', label: '프로필' },
  { value: 'roles', label: '관리자 역할', short: '역할' },
  { value: 'logs', label: '로그' },
] as const

const PAGE = cn('mx-auto flex w-full max-w-4xl flex-col gap-5 pt-6', TOUCH)

/**
 * The tabs stand on the hairline that starts their content: the control's sliding thumb becomes the line under
 * the open tab. On a phone they spread over the width, so all of them show without scrolling.
 */
const TAB_ROW =
  'h-11 w-full max-w-none justify-between gap-0 rounded-none bg-transparent p-0 shadow-[inset_0_-1px_0_var(--border)] before:top-auto! before:bottom-0! before:h-0.5 before:rounded-none! before:bg-ink! before:shadow-none! sm:justify-start sm:gap-6 sm:overflow-visible'
const TAB =
  'rounded-sm border-0 px-0 text-sm aria-selected:bg-transparent aria-selected:shadow-none after:absolute after:-inset-x-2.5 after:inset-y-0 first:after:left-0 last:after:right-0'

/** One user, in detail: who they are, what they can open, and what has happened to them. */
export function UserDetailPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const session = useQuery(sessionQuery)
  const detail = useUserData<PersonDetail>(id, 'detail')
  const { superAdmin, can, canChange } = useAdminAccess()
  const [urlTab, setTab] = useUrlValue('tab')
  /** The group this person was found in, so going back returns to it. */
  const [fromGroup] = useUrlValue('group')
  const [linkOpen, setLinkOpen] = useState(false)
  /** Unsaved edits on the profile tab stay while another tab is looked at. */
  const [profileDirty, setProfileDirty] = useState(false)

  const back = (
    <BackLink to="/admin/users" search={fromGroup ? { group: fromGroup } : {}}>
      {superAdmin ? '사용자 목록' : '사용자 찾기'}
    </BackLink>
  )

  if (detail.isPending) {
    return (
      <div className={PAGE}>
        <div className="flex flex-col gap-2">
          {back}
          <div className="flex items-center gap-3.5">
            <Skeleton className="size-12 rounded-full" />
            <div className="flex flex-col gap-2">
              <Skeleton className="h-6 w-40 rounded-md" />
              <Skeleton className="h-4 w-64 rounded-md" />
            </div>
          </div>
        </div>
        <Skeleton className="h-11 w-full rounded-md" />
        <Loading />
      </div>
    )
  }
  if (detail.error) {
    return (
      <div className={PAGE}>
        {back}
        <Alert variant="destructive">
          <AlertDescription>사용자를 찾을 수 없거나 불러오지 못했어요.</AlertDescription>
        </Alert>
      </div>
    )
  }

  const user = detail.data.user
  const role = user.roles.join(',')
  const changeable = canChange({ role })
  const canReadLogs = can('GET', '/api/admin/audit-events')
  const canSendLink = changeable && can('POST', `/api/admin/users/${id}/activation-link`)
  const canResetMfa = changeable && can('POST', `/api/admin/users/${id}/mfa/reset`)
  const tabs = TABS.filter((entry) => entry.value !== 'logs' || canReadLogs)
  const tab = tabs.find((entry) => entry.value === urlTab)?.value ?? 'apps'
  // A role that helps users says why this one is out of its hands; a read-only role has nothing to explain.
  const helps = !superAdmin && can('POST', `/api/admin/users/${id}/activation-link`)

  return (
    <div className={PAGE}>
      <div className="flex flex-col gap-2">
        {back}
        <header className="flex flex-col gap-x-6 gap-y-4 md:flex-row md:items-center">
          <div className="flex min-w-0 flex-1 items-start gap-3.5">
            <Avatar className="size-12">
              <AvatarImage src={picturePath(user.picture) ?? undefined} alt="" />
              <AvatarFallback className="text-md">{(user.name || user.email).slice(0, 2).toUpperCase()}</AvatarFallback>
            </Avatar>
            <div className="flex min-w-0 flex-col gap-0.5">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <h1 className="text-2xl leading-tight font-semibold tracking-[-0.02em] break-keep wrap-anywhere text-ink">{user.name}</h1>
                <span className="flex flex-wrap items-center gap-1.5 empty:hidden">
                  <RoleBadges role={role} />
                  <StateBadge active={user.active} locked={user.lockedDown} />
                  {user.openReports > 0 ? <Badge variant="destructive">신고 {user.openReports}건</Badge> : null}
                </span>
              </div>
              <p className="flex flex-wrap gap-x-3 text-[13px] text-ink-2">
                <span className="wrap-anywhere">{user.email}</span>
                <span className="text-ink-3">
                  마지막 로그인 {user.lastLoginAt ? <Day value={user.lastLoginAt} /> : '기록 없음'} · 가입 <Day value={user.createdAt} />
                  {user.twoFactorEnabled ? ' · 2차 인증 사용' : ''}
                </span>
              </p>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-1.5 empty:hidden">
            {canSendLink ? (
              <Button variant="outline" onClick={() => setLinkOpen(true)}>
                <LinkIcon data-icon="inline-start" />
                비밀번호 설정 링크
              </Button>
            ) : null}
            <UserActions
              user={{ id: user.id, name: user.name, email: user.email, role, banned: !user.active }}
              currentUserId={session.data?.user.id}
              onUnlocked={() => setLinkOpen(true)}
              surface="page"
            />
          </div>
        </header>
        {helps && !changeable ? (
          <Alert role="note" className="mt-2">
            <AlertDescription>관리자 역할이 있는 계정이라 볼 수만 있어요. 도움이 필요하면 최고 관리자에게 요청하세요.</AlertDescription>
          </Alert>
        ) : helps && (user.lockedDown || !user.active) ? (
          <Alert role="note" className="mt-2">
            <AlertDescription>{user.lockedDown ? '잠긴 계정은' : '비활성 계정은'} 최고 관리자만 다시 쓸 수 있게 할 수 있어요.</AlertDescription>
          </Alert>
        ) : null}
      </div>

      <Tabs
        value={tab}
        onValueChange={(value) => {
          clearPicks()
          setTab(value === 'apps' ? undefined : value)
        }}
        className="gap-5"
      >
        <TabsList aria-label="사용자 정보" className={TAB_ROW}>
          {tabs.map((entry) => (
            <TabsTrigger key={entry.value} value={entry.value} className={TAB}>
              {'short' in entry ? (
                <>
                  <span className="sm:hidden">{entry.short}</span>
                  <span className="max-sm:hidden">{entry.label}</span>
                </>
              ) : (
                entry.label
              )}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="apps">
          <div className="flex flex-col gap-7">
            <ApplicationsTab id={id} name={user.name} email={user.email} />
            <AppSessions id={id} canEnd={changeable && can('POST', `/api/admin/users/${id}/app-sessions/revoke`)} />
          </div>
        </TabsContent>
        <TabsContent value="groups"><GroupsTab id={id} canEdit={can('POST', '/api/admin/directory-groups/id/members')} /></TabsContent>
        <TabsContent value="authenticators"><AuthenticatorsTab id={id} name={user.name} email={user.email} canManage={canResetMfa} /></TabsContent>
        <TabsContent value="devices"><DevicesTab id={id} canEnd={changeable && can('DELETE', `/api/admin/users/${id}/sessions/id`)} /></TabsContent>
        <TabsContent value="profile" forceMount={profileDirty}>
          <ProfileTab id={id} email={user.email} canEdit={can('PUT', `/api/admin/users/${id}/profile`)} superAdmin={superAdmin} onDirty={setProfileDirty} />
        </TabsContent>
        <TabsContent value="roles"><RolesTab user={{ id: user.id, name: user.name, email: user.email, role }} canEdit={superAdmin} /></TabsContent>
        {canReadLogs ? <TabsContent value="logs"><LogsTab id={id} /></TabsContent> : null}
      </Tabs>

      {linkOpen ? <ActivationLinkDialog key={user.id} user={user} onClose={() => setLinkOpen(false)} /> : null}
    </div>
  )
}
