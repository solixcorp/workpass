import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AppWindowIcon, LinkIcon, PlusIcon, ShieldIcon, TagsIcon, XIcon } from 'lucide-react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useState, type FormEvent } from 'react'
import { PageHeader } from '@/components/page'
import { Paginator } from '@/components/paginator'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { AttributesDialog, type AttributeTarget } from './attributes-dialog'
import { UserActions } from './user-actions'
import { UsersBulkBar } from './users-bulk-bar'
import { PickAllHead, usePrunePicks } from '@/components/pick'
import { findUsers, useLockedDown } from './list-data'
import { NO_PASSWORD, withoutPasswordPath } from './list-logic'
import { Day, OpenRow, SearchField } from './list-parts'
import { UserAppsDialog, type ActivityUser } from './user-apps-dialog'
import { UserMfaDialog, type MfaUser } from './user-mfa-dialog'
import {
  ActivationDeliveryOptions,
  ActivationLinkDialog,
  ActivationResultDialog,
  type ActivationDelivery,
  type ActivationLinkState,
  type ActivationOutcome,
} from './activation-link-dialog'
import { apiFetch } from '@/lib/api'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { clearPicks, useSelectAll } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { DelegatedAdminsSection } from './delegated-admins-section'
import { serverText, useUrlValue } from './people-data'
import { PeopleFinder } from './people-finder'
import { RegistrationRequests } from './registration-requests'
import { useWaitingRegistrations } from './registration-requests-query'
import { RoleBadges, StateBadge } from './user-badges'

const PAGE_SIZE = 25

type AdminUser = {
  id: string
  name: string
  email: string
  role?: string | null
  banned?: boolean | null
  image?: string | null
  createdAt: string | Date
}

/**
 * People. The full administrator gets the whole list and the administrators' tab; an auditor or helpdesk
 * administrator, whom the server gives no list, gets a way in through the groups.
 */
export function UsersPage() {
  const { superAdmin, can } = useAdminAccess()
  if (superAdmin) return <UserDirectory />
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="사용자"
        description={can('POST', '/api/admin/users/id/mfa/reset') ? '로그인과 2차 인증을 도와줄 사용자를 찾아요.' : '계정 상태와 로그인 기록을 확인할 사용자를 찾아요.'}
      />
      <PeopleFinder />
    </div>
  )
}

function UserDirectory() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { data: session } = useQuery(sessionQuery)
  const [tab, setTab] = useUrlValue('tab')
  const view = tab === 'admins' || tab === 'requests' ? tab : 'users'
  const asking = useWaitingRegistrations()
  const [assignOpen, setAssignOpen] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [mfaUser, setMfaUser] = useState<MfaUser | null>(null)
  const [appsUser, setAppsUser] = useState<ActivityUser | null>(null)
  const [attrTarget, setAttrTarget] = useState<AttributeTarget | null>(null)
  const [linkDialog, setLinkDialog] = useState<ActivationLinkState | null>(null)
  const [linkUser, setLinkUser] = useState<AdminUser | null>(null)
  // In the address, so going back from a person returns to the same search.
  const [urlSearch, setSearch] = useUrlValue('q')
  const search = urlSearch ?? ''
  const [filter, setFilter] = useUrlValue('filter')
  const unset = filter === NO_PASSWORD
  const [page, setPage] = useState(0)

  const { data, isPending, error } = useQuery({
    queryKey: ['admin', 'users', search, page, unset],
    queryFn: () =>
      unset
        ? apiFetch<{ users: AdminUser[]; total: number }>(withoutPasswordPath(search, PAGE_SIZE, page * PAGE_SIZE))
        : findUsers<AdminUser>(search, PAGE_SIZE, page * PAGE_SIZE),
    placeholderData: keepPreviousData,
  })

  const users = data?.users ?? []
  const total = data?.total ?? 0
  const ids = users.map((user) => user.id)
  useSelectAll(() => (view === 'users' ? ids : []))
  usePrunePicks(data ? ids : undefined)

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="사용자"
        description="계정을 추가하고 로그인과 접근을 관리해요."
        actions={
          view === 'admins' ? (
            <Button onClick={() => setAssignOpen(true)}>
              <PlusIcon data-icon="inline-start" />관리자 추가
            </Button>
          ) : (
            <Button onClick={() => setCreateOpen(true)}>
              <PlusIcon data-icon="inline-start" />사용자 추가
            </Button>
          )
        }
      />

      <Tabs
        value={view}
        onValueChange={(next) => {
          clearPicks()
          setTab(next === 'users' ? undefined : next)
        }}
        className="gap-6"
      >
        <TabsList>
          <TabsTrigger value="users">모든 사용자</TabsTrigger>
          <TabsTrigger value="admins">관리자</TabsTrigger>
          <TabsTrigger value="requests">계정 신청{asking ? <span className="tabular-nums"> {asking}</span> : null}</TabsTrigger>
        </TabsList>
        <TabsContent value="users" className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <SearchField
              label="이름이나 이메일로 검색"
              value={search}
              onSearch={(text) => {
                setPage(0)
                setSearch(text || undefined)
              }}
            />
            {unset ? (
              <Button
                variant="secondary"
                size="sm"
                className="max-md:h-10"
                aria-label="비밀번호 미설정 필터 해제"
                onClick={() => {
                  setPage(0)
                  setFilter(undefined)
                }}
              >
                비밀번호 미설정
                <XIcon data-icon="inline-end" />
              </Button>
            ) : null}
            {unset && data ? (
              <span className="text-[13px] text-ink-2 tabular-nums" aria-live="polite">
                {total.toLocaleString('ko-KR')}명
              </span>
            ) : null}
          </div>

          {error ? (
            <Alert variant="destructive">
              <AlertDescription>사용자 목록을 불러오지 못했어요.</AlertDescription>
            </Alert>
          ) : isPending ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 6 }, (_, index) => (
                <Skeleton key={index} className="h-12 rounded-md" />
              ))}
            </div>
          ) : users.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{search ? '찾는 사용자가 없어요' : unset ? '모두 비밀번호를 설정했어요' : '아직 사용자가 없어요'}</EmptyTitle>
                <EmptyDescription>{search ? '이름이나 이메일의 일부를 입력해 보세요.' : unset ? '필터를 해제하면 모든 사용자가 보여요.' : '사용자를 추가하면 여기에 나와요.'}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <PickAllHead ids={ids} label="이 페이지의 사용자 모두 선택" />
                    <TableHead>사용자</TableHead>
                    <TableHead className="max-sm:hidden">가입일</TableHead>
                    <TableHead className="w-px">
                      <span className="sr-only">더 보기</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {users.map((user) => (
                    <OpenRow
                      key={user.id}
                      pickable
                      id={user.id}
                      label={user.name || user.email}
                      onOpen={() => void navigate({ to: '/admin/users/$id', params: { id: user.id } })}
                    >
                      {/* The name cell takes what is left, so long addresses are cut rather than pushing the menu off a phone. */}
                      <TableCell className="w-full max-w-0">
                        <div className="flex items-center gap-3">
                          <Avatar size="sm">
                            <AvatarImage src={picturePath(user.image) ?? undefined} alt="" />
                            <AvatarFallback>{(user.name || user.email).slice(0, 2).toUpperCase()}</AvatarFallback>
                          </Avatar>
                          <div className="flex min-w-0 flex-col">
                            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                              <Link to="/admin/users/$id" params={{ id: user.id }} className="truncate font-medium text-ink underline-offset-4 hover:underline">
                                {user.name || user.email}
                              </Link>
                              <RoleBadges role={user.role} />
                              <AccountState user={user} />
                            </span>
                            <span className="truncate text-xs text-ink-3">{user.email}</span>
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="text-ink-2 max-sm:hidden">
                        <Day value={user.createdAt} />
                      </TableCell>
                      <TableCell className="w-px text-right">
                        <UserActions user={user} currentUserId={session?.user.id} onUnlocked={() => setLinkUser(user)}>
                          <DropdownMenuItem onSelect={() => setLinkUser(user)}>
                            <LinkIcon />
                            비밀번호 설정 링크
                          </DropdownMenuItem>
                          <DropdownMenuItem onSelect={() => setMfaUser({ id: user.id, name: user.name, email: user.email })}>
                            <ShieldIcon />
                            2차 인증 관리
                          </DropdownMenuItem>
                          <DropdownMenuItem onSelect={() => setAppsUser({ id: user.id, name: user.name, email: user.email })}>
                            <AppWindowIcon />
                            연결된 앱
                          </DropdownMenuItem>
                          <DropdownMenuItem onSelect={() => setAttrTarget({ type: 'user', id: user.id, label: user.email })}>
                            <TagsIcon />
                            속성
                          </DropdownMenuItem>
                        </UserActions>
                      </TableCell>
                    </OpenRow>
                  ))}
                </TableBody>
              </Table>
              <Paginator page={page + 1} pageSize={PAGE_SIZE} total={total} onPage={(next) => setPage(next - 1)} />
            </>
          )}
        </TabsContent>
        <TabsContent value="admins">
          <DelegatedAdminsSection assignOpen={assignOpen} onAssignOpenChange={setAssignOpen} />
        </TabsContent>
        <TabsContent value="requests">
          <RegistrationRequests />
        </TabsContent>
      </Tabs>
      <UsersBulkBar users={users} currentUserId={session?.user.id} />
      <UserMfaDialog user={mfaUser} onClose={() => setMfaUser(null)} />
      <UserAppsDialog user={appsUser} onClose={() => setAppsUser(null)} />
      <AttributesDialog target={attrTarget} onClose={() => setAttrTarget(null)} />
      <CreateUserDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={(state) => {
          setLinkDialog(state)
          void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
        }}
      />
      <ActivationResultDialog state={linkDialog} onClose={() => setLinkDialog(null)} />
      {linkUser ? <ActivationLinkDialog key={linkUser.id} user={linkUser} onClose={() => setLinkUser(null)} /> : null}
    </div>
  )
}

/** 비활성, or 잠김 when the account is locked down. */
function AccountState({ user }: { user: AdminUser }) {
  const locked = useLockedDown(user.id, Boolean(user.banned))
  return <StateBadge active={!user.banned} locked={locked} />
}

function CreateUserDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: (state: ActivationLinkState) => void
}) {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [delivery, setDelivery] = useState<ActivationDelivery>('email')
  const [error, setError] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      apiFetch<{ user: { email: string }; activation: ActivationOutcome }>('/api/admin/users', {
        method: 'POST',
        body: JSON.stringify({ name, email, sendEmail: delivery === 'email' }),
      }),
    onSuccess: (result) => {
      setName('')
      setEmail('')
      setDelivery('email')
      setError(null)
      onOpenChange(false)
      onCreated({ email: result.user.email, outcome: result.activation })
    },
    onError: (failure: Error) => setError(serverText(failure, '사용자를 추가하지 못했어요. 잠시 후 다시 시도하세요.')),
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} noValidate className="flex flex-col gap-6">
          <DialogHeader>
            <DialogTitle>사용자 추가</DialogTitle>
            <DialogDescription>
              계정을 만들고 비밀번호 설정 링크의 전달 방법을 선택하세요.
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            <Field>
              <FieldLabel htmlFor="new-user-name">이름</FieldLabel>
              <Input id="new-user-name" required value={name} onChange={(event) => setName(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="new-user-email">이메일</FieldLabel>
              <Input
                id="new-user-email"
                type="email"
                required
                autoCapitalize="off"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
              />
            </Field>
            <ActivationDeliveryOptions value={delivery} onChange={setDelivery} disabled={create.isPending} />
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              취소
            </Button>
            <Button type="submit" disabled={create.isPending || !name.trim() || !email.trim()}>
              {create.isPending ? <Spinner data-icon="inline-start" /> : null}
              {delivery === 'email' ? '추가 및 이메일 발송' : '추가 및 링크 만들기'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
