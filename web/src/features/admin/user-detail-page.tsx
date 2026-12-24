import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from '@tanstack/react-router'
import { ChevronLeftIcon, LinkIcon, ShieldIcon, TagsIcon } from 'lucide-react'
import { useState } from 'react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { clearPicks } from '@/lib/selection'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { useAdminAccess } from '@/lib/use-admin-access'
import { useUrlValue, type PersonDetail } from './people-data'
import { RoleBadges, StateBadge } from './user-badges'
import { AttributesDialog } from './attributes-dialog'
import { ActivationLinkDialog } from './activation-link-dialog'
import { UserActions } from './user-actions'
import { UserMfaDialog } from './user-mfa-dialog'
import { Day } from './list-parts'
import { AppSessions } from './user-detail/app-sessions'
import { ApplicationsTab, GroupsTab } from './user-detail/apps-groups'
import { AuthenticatorsTab, DevicesTab } from './user-detail/devices-auth'
import { ProfileTab } from './user-detail/profile-tab'
import { LogsTab, RolesTab } from './user-detail/roles-logs'
import { useUserData } from './user-detail/shared'

const TABS = [
  { value: 'apps', label: '앱' },
  { value: 'groups', label: '그룹' },
  { value: 'authenticators', label: '인증 수단' },
  { value: 'devices', label: '기기' },
  { value: 'profile', label: '프로필' },
  { value: 'roles', label: '관리자 역할' },
  { value: 'logs', label: '로그' },
] as const

/** One user, in detail: who they are, what they can open, and what has happened to them. */
export function UserDetailPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const session = useQuery(sessionQuery)
  const detail = useUserData<PersonDetail>(id, 'detail')
  const { superAdmin, can, canChange } = useAdminAccess()
  const [urlTab, setTab] = useUrlValue('tab')
  /** The group this person was found in, so going back returns to it. */
  const [fromGroup] = useUrlValue('group')
  const [attributes, setAttributes] = useState(false)
  const [linkOpen, setLinkOpen] = useState(false)
  const [mfaOpen, setMfaOpen] = useState(false)

  const back = (
    <Button asChild variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2">
      <Link to="/admin/users" search={(fromGroup ? { group: fromGroup } : {}) as never}>
        <ChevronLeftIcon data-icon="inline-start" />
        {superAdmin ? '사용자 목록' : '사용자 찾기'}
      </Link>
    </Button>
  )

  if (detail.isPending) {
    return (
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
        <div className="flex flex-col gap-2 pt-6">
          {back}
          <div className="flex items-center gap-3">
            <Skeleton className="size-10 rounded-full" />
            <Skeleton className="h-8 w-56 rounded-md" />
          </div>
        </div>
        <Skeleton className="h-64 w-full rounded-lg" />
      </div>
    )
  }
  if (detail.error) {
    return (
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
        <div className="flex flex-col gap-2 pt-6">{back}</div>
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
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <div className="flex flex-col gap-2 pt-6">
        {back}
        <PageHeader
          className="pt-0"
          title={
            <span className="flex min-w-0 items-center gap-3">
              <Avatar size="lg">
                <AvatarImage src={picturePath(user.picture) ?? undefined} alt="" />
                <AvatarFallback>{(user.name || user.email).slice(0, 2).toUpperCase()}</AvatarFallback>
              </Avatar>
              <span className="truncate">{user.name}</span>
            </span>
          }
          description={user.email}
        >
          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="flex flex-wrap items-center gap-1.5 empty:hidden">
              <RoleBadges role={role} />
              <StateBadge active={user.active} locked={user.lockedDown} />
              {user.openReports > 0 ? <Badge variant="destructive">신고 {user.openReports}건</Badge> : null}
            </span>
            <span className="text-xs text-ink-3">
              마지막 로그인 {user.lastLoginAt ? <Day value={user.lastLoginAt} /> : '기록 없음'} · 가입 <Day value={user.createdAt} />
              {user.twoFactorEnabled ? ' · 2차 인증 사용' : ''}
            </span>
          </div>
          {/* Under the name, not beside it: on a phone a header action would split the name from the address. */}
          <div className="mt-4 flex flex-wrap items-center gap-2 empty:hidden">
            {canSendLink ? (
              <Button variant="outline" onClick={() => setLinkOpen(true)}>
                <LinkIcon data-icon="inline-start" />
                비밀번호 설정 링크
              </Button>
            ) : null}
            {canResetMfa ? (
              <Button variant="outline" onClick={() => setMfaOpen(true)}>
                <ShieldIcon data-icon="inline-start" />
                2차 인증 관리
              </Button>
            ) : null}
            <UserActions
              user={{ id: user.id, name: user.name, email: user.email, role, banned: !user.active }}
              currentUserId={session.data?.user.id}
              onUnlocked={() => setLinkOpen(true)}
              surface="page"
            >
              <DropdownMenuItem onSelect={() => setAttributes(true)}>
                <TagsIcon />
                속성
              </DropdownMenuItem>
            </UserActions>
          </div>
        </PageHeader>
        {helps && !changeable ? (
          <Alert role="note" className="mt-3">
            <AlertDescription>관리자 역할이 있는 계정이라 볼 수만 있어요. 도움이 필요하면 최고 관리자에게 요청하세요.</AlertDescription>
          </Alert>
        ) : helps && (user.lockedDown || !user.active) ? (
          <Alert role="note" className="mt-3">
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
        className="gap-6"
      >
        <div className="overflow-x-auto">
          <TabsList className="max-w-none whitespace-nowrap">
            {tabs.map((entry) => (
              <TabsTrigger key={entry.value} value={entry.value}>
                {entry.label}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
        <TabsContent value="apps">
          <div className="flex flex-col gap-8">
            <ApplicationsTab id={id} name={user.name} email={user.email} />
            <AppSessions id={id} canEnd={changeable && can('POST', `/api/admin/users/${id}/app-sessions/revoke`)} />
          </div>
        </TabsContent>
        <TabsContent value="groups"><GroupsTab id={id} canEdit={can('POST', '/api/admin/directory-groups/id/members')} /></TabsContent>
        <TabsContent value="profile"><ProfileTab id={id} canEdit={can('PUT', `/api/admin/users/${id}/profile`)} /></TabsContent>
        <TabsContent value="devices"><DevicesTab id={id} canEnd={changeable && can('DELETE', `/api/admin/users/${id}/sessions/id`)} /></TabsContent>
        <TabsContent value="roles"><RolesTab user={{ id: user.id, name: user.name, email: user.email, role }} canEdit={superAdmin} /></TabsContent>
        <TabsContent value="authenticators"><AuthenticatorsTab id={id} name={user.name} email={user.email} canManage={canResetMfa} /></TabsContent>
        {canReadLogs ? <TabsContent value="logs"><LogsTab id={id} /></TabsContent> : null}
      </Tabs>

      <AttributesDialog target={attributes ? { type: 'user', id: user.id, label: user.email } : null} onClose={() => setAttributes(false)} />
      {linkOpen ? <ActivationLinkDialog key={user.id} user={user} onClose={() => setLinkOpen(false)} /> : null}
      <UserMfaDialog user={mfaOpen ? { id: user.id, name: user.name, email: user.email } : null} onClose={() => setMfaOpen(false)} />
    </div>
  )
}
