import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AppWindowIcon, LinkIcon, PlusIcon, SearchIcon, ShieldIcon, TagsIcon } from 'lucide-react'
import { Link } from '@tanstack/react-router'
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
import { Input } from '@/components/ui/input'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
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
import { PickAllHead, PickRow, usePrunePicks } from '@/components/pick'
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
import { authClient } from '@/lib/auth-client'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { formatDateTime } from '@/lib/format'
import { clearPicks, useSelectAll } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { DelegatedAdminsSection } from './delegated-admins-section'
import { serverText, useUrlValue } from './people-data'
import { PeopleFinder } from './people-finder'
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
  const { data: session } = useQuery(sessionQuery)
  const [tab, setTab] = useUrlValue('tab')
  const view = tab === 'admins' ? 'admins' : 'users'
  const [assignOpen, setAssignOpen] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [mfaUser, setMfaUser] = useState<MfaUser | null>(null)
  const [appsUser, setAppsUser] = useState<ActivityUser | null>(null)
  const [attrTarget, setAttrTarget] = useState<AttributeTarget | null>(null)
  const [linkDialog, setLinkDialog] = useState<ActivationLinkState | null>(null)
  const [linkUser, setLinkUser] = useState<AdminUser | null>(null)
  const [term, setTerm] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)

  const { data, isPending, error } = useQuery({
    queryKey: ['admin', 'users', search, page],
    queryFn: async () => {
      const result = await authClient.admin.listUsers({
        query: {
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
          sortBy: 'createdAt',
          sortDirection: 'desc',
          ...(search
            ? { searchField: 'email' as const, searchOperator: 'contains' as const, searchValue: search }
            : {}),
        },
      })
      if (result.error) throw new Error(result.error.message ?? 'Failed to load users')
      return result.data as { users: AdminUser[]; total: number }
    },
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
        description="계정을 추가하고 상태, 권한, 로그인 수단을 관리해요."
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
          setTab(next === 'admins' ? 'admins' : undefined)
        }}
        className="gap-6"
      >
        <TabsList>
          <TabsTrigger value="users">모든 사용자</TabsTrigger>
          <TabsTrigger value="admins">관리자</TabsTrigger>
        </TabsList>
        <TabsContent value="users" className="flex flex-col gap-4">
        <form
          className="flex w-full max-w-md items-center gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            setPage(0)
            setSearch(term.trim())
          }}
        >
          <InputGroup className="max-w-sm">
            <InputGroupAddon>
              <SearchIcon />
            </InputGroupAddon>
            <InputGroupInput
              aria-label="이메일 검색"
              placeholder="이메일로 검색"
              value={term}
              onChange={(event) => setTerm(event.target.value)}
            />
          </InputGroup>
          <Button type="submit" variant="outline">검색</Button>
        </form>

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
              <EmptyTitle>찾는 사용자가 없어요</EmptyTitle>
              <EmptyDescription>검색어를 바꿔 보세요.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <PickAllHead ids={ids} label="이 페이지의 사용자 모두 선택" />
                  <TableHead>사용자</TableHead>
                  <TableHead>역할</TableHead>
                  <TableHead>상태</TableHead>
                  <TableHead>가입일</TableHead>
                  <TableHead className="w-40 sticky right-0 bg-background" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((user) => (
                  <PickRow key={user.id} id={user.id} label={user.name || user.email}>
                    <TableCell>
                      <div className="flex items-center gap-3">
                        <Avatar size="sm">
                          <AvatarImage src={picturePath(user.image) ?? undefined} alt="" />
                          <AvatarFallback>
                            {(user.name || user.email).slice(0, 2).toUpperCase()}
                          </AvatarFallback>
                        </Avatar>
                        <div className="flex min-w-0 flex-col">
                          <Link to="/admin/users/$id" params={{ id: user.id }} className="truncate font-medium text-ink underline-offset-4 hover:underline">
                            {user.name}
                          </Link>
                          <span className="truncate text-xs text-ink-3">{user.email}</span>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <RoleBadges role={user.role} />
                    </TableCell>
                    <TableCell>
                      <StateBadge active={!user.banned} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-ink-2 tabular-nums">
                      {formatDateTime(user.createdAt)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap sticky right-0 bg-background">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`${user.email} 속성`}
                        onClick={() => setAttrTarget({ type: 'user', id: user.id, label: user.email })}
                      >
                        <TagsIcon />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`${user.email} 연결된 앱`}
                        onClick={() => setAppsUser({ id: user.id, name: user.name, email: user.email })}
                      >
                        <AppWindowIcon />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`${user.email} 2차 인증 관리`}
                        onClick={() => setMfaUser({ id: user.id, name: user.name, email: user.email })}
                      >
                        <ShieldIcon />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`${user.email} 비밀번호 설정 링크`}
                        onClick={() => setLinkUser(user)}
                      >
                        <LinkIcon />
                      </Button>
                      <UserActions user={user} currentUserId={session?.user.id} onUnlocked={() => setLinkUser(user)} />
                    </TableCell>
                  </PickRow>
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
