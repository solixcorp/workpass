import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from '@tanstack/react-router'
import { ChevronLeftIcon, LinkIcon, ScrollTextIcon, TagsIcon } from 'lucide-react'
import { useState } from 'react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { formatDateTime } from '@/lib/format'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { AttributesDialog } from './attributes-dialog'
import { ActivationLinkDialog } from './activation-link-dialog'
import { UserActions } from './user-actions'
import { AppSessions } from './user-detail/app-sessions'
import { ApplicationsTab, GroupsTab } from './user-detail/apps-groups'
import { AuthenticatorsTab, DevicesTab } from './user-detail/devices-auth'
import { ProfileTab } from './user-detail/profile-tab'
import { LogsTab, RolesTab } from './user-detail/roles-logs'
import { useUserData } from './user-detail/shared'

type Detail = {
  user: {
    id: string
    name: string
    email: string
    username: string | null
    roles: string[]
    active: boolean
    lockedDown: boolean
    emailVerified: boolean
    phoneNumber: string | null
    picture?: string | null
    twoFactorEnabled: boolean
    createdAt: string
    lastLoginAt: string | null
    openReports: number
  }
}

const TABS = [
  { value: 'apps', label: '앱' },
  { value: 'groups', label: '그룹' },
  { value: 'profile', label: '프로필' },
  { value: 'devices', label: '기기' },
  { value: 'roles', label: '관리자 역할' },
  { value: 'authenticators', label: '인증 수단' },
  { value: 'logs', label: '로그' },
] as const

/** One user, in detail: who they are, what they can open, and what has happened to them. */
export function UserDetailPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const session = useQuery(sessionQuery)
  const detail = useUserData<Detail>(id, 'detail')
  const [tab, setTab] = useState<(typeof TABS)[number]['value']>('apps')
  const [attributes, setAttributes] = useState(false)
  const [linkOpen, setLinkOpen] = useState(false)

  const back = (
    <Button asChild variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2">
      <Link to="/admin/users">
        <ChevronLeftIcon data-icon="inline-start" />
        사용자 목록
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
  const isAdmin = user.roles.includes('admin')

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
          actions={
            <>
              <Button variant="outline" onClick={() => setTab('logs')}>
                <ScrollTextIcon data-icon="inline-start" />
                로그 보기
              </Button>
              <Button variant="outline" onClick={() => setAttributes(true)}>
                <TagsIcon data-icon="inline-start" />
                속성
              </Button>
              <Button variant="outline" onClick={() => setLinkOpen(true)}>
                <LinkIcon data-icon="inline-start" />
                비밀번호 설정 링크
              </Button>
              <UserActions
                user={{ id: user.id, name: user.name, email: user.email, role: user.roles.join(','), banned: !user.active }}
                currentUserId={session.data?.user.id}
                onUnlocked={() => setLinkOpen(true)}
                triggerSize="icon"
              />
            </>
          }
        >
          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="flex flex-wrap items-center gap-1.5">
              {isAdmin ? <Badge>관리자</Badge> : <Badge variant="outline">사용자</Badge>}
              {user.lockedDown ? <Badge variant="destructive">잠김</Badge> : user.active ? <Badge variant="secondary">활성</Badge> : <Badge variant="destructive">비활성</Badge>}
              {user.openReports > 0 ? <Badge variant="destructive">신고 {user.openReports}건</Badge> : null}
            </span>
            <span className="text-xs text-ink-3 tabular-nums">
              마지막 로그인 {user.lastLoginAt ? formatDateTime(user.lastLoginAt) : '기록 없음'} · 가입 {formatDateTime(user.createdAt)}
              {user.twoFactorEnabled ? ' · 2차 인증 사용' : ''}
            </span>
          </div>
        </PageHeader>
      </div>

      <Tabs value={tab} onValueChange={(value) => setTab(value as typeof tab)} className="gap-6">
        <TabsList>
          {TABS.map((entry) => (
            <TabsTrigger key={entry.value} value={entry.value}>
              {entry.label}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="apps">
          <div className="flex flex-col gap-8">
            <ApplicationsTab id={id} name={user.name} email={user.email} />
            <AppSessions id={id} />
          </div>
        </TabsContent>
        <TabsContent value="groups"><GroupsTab id={id} /></TabsContent>
        <TabsContent value="profile"><ProfileTab id={id} /></TabsContent>
        <TabsContent value="devices"><DevicesTab id={id} /></TabsContent>
        <TabsContent value="roles"><RolesTab roles={user.roles} /></TabsContent>
        <TabsContent value="authenticators"><AuthenticatorsTab id={id} name={user.name} email={user.email} /></TabsContent>
        <TabsContent value="logs"><LogsTab id={id} /></TabsContent>
      </Tabs>

      <AttributesDialog target={attributes ? { type: 'user', id: user.id, label: user.email } : null} onClose={() => setAttributes(false)} />
      {linkOpen ? <ActivationLinkDialog key={user.id} user={user} onClose={() => setLinkOpen(false)} /> : null}
    </div>
  )
}
