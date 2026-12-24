import { ConfirmAction } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CopyIcon, PencilIcon, PlusIcon, RefreshCwIcon, TagsIcon, Trash2Icon, UserMinusIcon, UsersIcon, XIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge, type BadgeVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'
import { accountsQuery, ORGANIZATION_KIND_LABELS, ROLE_LABELS, type Account } from '@/lib/accounts'
import { OrganizationApplications, OrganizationAppPicker } from './organization-applications'
import { AttributesDialog, type AttributeTarget } from './attributes-dialog'
import { formatDateTime } from '@/lib/format'
import { matchesText, memberCount } from './list-logic'
import { findUsers } from './list-data'
import { Day, OpenRow, RowMenu, SearchField } from './list-parts'
import { serverText, usePeople, useUrlValue } from './people-data'
import { PickAllHead, PickItem, PickSpacer, usePrunePicks } from '@/components/pick'
import { clearPicks, getPicked, useSelectAll } from '@/lib/selection'
import { AccountsBulkBar, ManageBulkBar } from './accounts-admin-bulk-bar'

export type Member = { userId: string; role: 'admin' | 'member'; grantedAt: string }
export type Invitation = {
  id?: string
  tokenPrefix: string
  role: 'admin' | 'member'
  createdAt: string
  expiresAt: string
  status: 'pending' | 'consumed' | 'accepted' | 'expired' | 'revoked'
  deliverTo: string | null
  deliveredAt?: string | null
}
type IssuedInvitation = { invitation: { id?: string; token: string }; delivered?: boolean }

const INVITATION_STATUS: Record<string, { label: string; variant: BadgeVariant }> = {
  pending: { label: '대기 중', variant: 'info' },
  accepted: { label: '사용됨', variant: 'success' },
  consumed: { label: '사용됨', variant: 'success' },
  expired: { label: '기한 지남', variant: 'outline' },
  revoked: { label: '취소됨', variant: 'secondary' },
}
type DirectoryUser = { id: string; name: string; email: string }

const listKey = ['admin', 'accounts'] as const
/** People offered to add at once; typing narrows them down. */
const CANDIDATES_SHOWN = 8

type OrganizationFormError = { field: 'name' | 'displayName' | 'description' | 'form'; message: string }

function organizationFormError(cause: unknown, fallback: string): OrganizationFormError {
  if (cause instanceof ApiError) {
    if (cause.status === 409) return { field: 'name', message: '이미 사용 중인 조직 ID예요. 다른 ID를 입력하세요.' }
    if (cause.status === 400 && cause.body && typeof cause.body === 'object') {
      const field = (cause.body as { field?: unknown }).field
      if (field === 'name') return { field, message: '조직 ID는 영문, 숫자, 점, 밑줄, 하이픈으로 1~128자까지 입력하세요.' }
      if (field === 'displayName') return { field, message: '조직 이름은 1~128자로 입력하세요. 줄바꿈과 제어 문자는 쓸 수 없어요.' }
      if (field === 'description') return { field, message: '설명은 제어 문자 없이 512자까지 입력하세요.' }
      if (field === 'applicationIds') return { field: 'form', message: '선택한 앱을 확인하세요. 삭제되었거나 사용할 수 없는 앱이 있어요.' }
      if (field === 'kind') return { field: 'form', message: '조직 유형을 다시 선택하세요.' }
    }
  }
  return { field: 'form', message: fallback }
}

export function AccountsAdminPage() {
  const queryClient = useQueryClient()
  const [createOpen, setCreateOpen] = useState(false)
  const [openId, setOpenId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Account | null>(null)
  const [attrTarget, setAttrTarget] = useState<AttributeTarget | null>(null)

  const { data, isPending, error } = useQuery(accountsQuery)

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/accounts/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      setPendingDelete(null)
      toast.success('조직을 삭제했어요.')
      await queryClient.invalidateQueries({ queryKey: listKey })
    },
    onError: (cause: unknown) => {
      setPendingDelete(null)
      toast.error(serverText(cause, '조직을 삭제하지 못했어요.'))
    },
  })

  const [term = '', setTerm] = useUrlValue('q')
  const accounts = data?.accounts ?? []
  const shown = accounts.filter((account) => matchesText(term, account.displayName, account.name, account.description))
  const ids = shown.map((account) => account.id)
  useSelectAll(() => ids)
  // While an organization is open, the picks belong to its dialog's lists.
  usePrunePicks(data && openId === null ? ids : undefined)

  /** Opening or closing an organization starts its lists (and the table's) with nothing picked. */
  const manage = (id: string | null) => {
    clearPicks()
    setOpenId(id)
  }

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="조직"
        description="구성원을 조직별로 관리해요. 외부 조직을 만들면 구성원이 이용할 앱을 직접 지정할 수 있어요."
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <PlusIcon data-icon="inline-start" />조직 추가
          </Button>
        }
      />

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>조직 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <div className="flex flex-col gap-2">
          {Array.from({ length: 3 }, (_, index) => (
            <Skeleton key={index} className="h-12 rounded-md" />
          ))}
        </div>
      ) : accounts.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>조직이 없어요</EmptyTitle>
            <EmptyDescription>내부 팀이나 외부 협력사 조직을 추가하고 멤버와 허용 앱을 관리하세요.</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" onClick={() => setCreateOpen(true)}>
              <PlusIcon data-icon="inline-start" />조직 추가
            </Button>
          </EmptyContent>
        </Empty>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SearchField label="이름, 조직 ID, 설명으로 검색" value={term} onSearch={(text) => setTerm(text || undefined)} />
            <span className="text-[13px] text-ink-2 tabular-nums" aria-live="polite">
              {term ? `${accounts.length}개 중 ${shown.length}개` : `${accounts.length}개`}
            </span>
          </div>
          {shown.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>찾는 조직이 없어요</EmptyTitle>
                <EmptyDescription>검색어를 바꿔 보세요.</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <PickAllHead ids={ids} label="조직 모두 선택" />
                  <TableHead>이름</TableHead>
                  <TableHead className="max-sm:hidden">설명</TableHead>
                  <TableHead className="w-px text-right">멤버</TableHead>
                  <TableHead className="max-md:hidden">만든 날짜</TableHead>
                  <TableHead className="w-px">
                    <span className="sr-only">더 보기</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((account) => (
                  <OpenRow key={account.id} pickable id={account.id} label={account.displayName} onOpen={() => manage(account.id)}>
                    <TableCell className="max-sm:w-full max-sm:max-w-0">
                      <div className="flex min-w-0 items-center gap-2">
                        <button type="button" className="truncate font-medium text-ink underline-offset-4 hover:underline" onClick={() => manage(account.id)}>
                          {account.displayName}
                        </button>
                        {account.kind === 'external' ? <Badge variant="outline">{ORGANIZATION_KIND_LABELS.external}</Badge> : null}
                      </div>
                    </TableCell>
                    <TableCell className="w-full max-w-0 truncate text-ink-2 max-sm:hidden">{account.description || '—'}</TableCell>
                    <TableCell className="w-px text-right text-ink-2 tabular-nums">{memberCount(account)}</TableCell>
                    <TableCell className="text-ink-2 max-md:hidden">
                      <Day value={account.createdAt} />
                    </TableCell>
                    <TableCell className="w-px text-right">
                      <RowMenu label={account.displayName}>
                        <DropdownMenuItem onSelect={() => manage(account.id)}>
                          <UsersIcon />
                          멤버와 초대 관리
                        </DropdownMenuItem>
                        <DropdownMenuItem onSelect={() => setAttrTarget({ type: 'account', id: account.id, label: account.displayName })}>
                          <TagsIcon />
                          속성
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(account)}>
                          <Trash2Icon />
                          삭제
                        </DropdownMenuItem>
                      </RowMenu>
                    </TableCell>
                  </OpenRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      )}

      <AccountsBulkBar accounts={shown} onDone={() => queryClient.invalidateQueries({ queryKey: listKey })} />
      <CreateAccountDialog open={createOpen} onOpenChange={setCreateOpen} />
      <ManageDialog accountId={openId} onClose={() => manage(null)} />
      <AttributesDialog target={attrTarget} onClose={() => setAttrTarget(null)} />

      <AlertDialog open={pendingDelete !== null} onOpenChange={(open) => !open && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{pendingDelete?.displayName} 조직을 삭제할까요?</AlertDialogTitle>
            <AlertDialogDescription>
              멤버 목록, 초대, 허용 앱, 활성 조직 선택과 조직 속성이 함께 지워져요. 외부 구성원은 다른 외부 조직에서 허용한 앱만 계속 이용할 수 있어요.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>취소</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={remove.isPending}
              onClick={(event) => {
                event.preventDefault()
                if (pendingDelete) remove.mutate(pendingDelete.id)
              }}
            >
              삭제
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function CreateAccountDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [description, setDescription] = useState('')
  const [kind, setKind] = useState<Account['kind']>('internal')
  const [applicationIds, setApplicationIds] = useState<string[]>([])
  const [failure, setFailure] = useState<OrganizationFormError | null>(null)

  const create = useMutation({
    mutationFn: () =>
      apiFetch('/api/admin/accounts', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), displayName: displayName.trim(), description: description.trim(), kind, applicationIds: kind === 'external' ? applicationIds : [] }),
      }),
    onSuccess: async () => {
      toast.success('조직을 만들었어요. 관리에서 멤버를 추가하거나 초대하세요.')
      setName('')
      setDisplayName('')
      setDescription('')
      setKind('internal')
      setApplicationIds([])
      setFailure(null)
      onOpenChange(false)
      await queryClient.invalidateQueries({ queryKey: listKey })
    },
    onError: (cause: unknown) => setFailure(organizationFormError(cause, '조직을 만들지 못했어요. 잠시 후 다시 시도하세요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !create.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>조직 추가</DialogTitle>
          <DialogDescription>만든 사람이 첫 관리자 멤버가 돼요. 외부 조직은 허용할 앱을 선택해 주세요.</DialogDescription>
        </DialogHeader>
        <form id="create-account" onSubmit={submit} noValidate>
          <FieldGroup>
            <Field data-invalid={failure?.field === 'displayName' || undefined}>
              <FieldLabel htmlFor="account-display-name">조직 이름</FieldLabel>
              <Input id="account-display-name" autoComplete="off" maxLength={128} placeholder="시그모이드" value={displayName} onChange={(event) => setDisplayName(event.target.value)} aria-invalid={failure?.field === 'displayName'} aria-describedby={failure?.field === 'displayName' ? 'account-display-name-error' : 'account-display-name-help'} />
              <FieldDescription id="account-display-name-help">화면과 초대 메일에 표시돼요. 한글과 공백을 사용할 수 있어요.</FieldDescription>
              {failure?.field === 'displayName' ? <FieldError id="account-display-name-error">{failure.message}</FieldError> : null}
            </Field>
            <Field data-invalid={failure?.field === 'name' || undefined}>
              <FieldLabel htmlFor="account-name">조직 ID</FieldLabel>
              <Input id="account-name" autoComplete="off" spellCheck={false} maxLength={128} placeholder="sigmoid-inc" value={name} onChange={(event) => setName(event.target.value)} aria-invalid={failure?.field === 'name'} aria-describedby={failure?.field === 'name' ? 'account-name-error' : 'account-name-help'} />
              <FieldDescription id="account-name-help">중복할 수 없는 식별자예요. 영문, 숫자, 점, 밑줄, 하이픈을 사용하세요.</FieldDescription>
              {failure?.field === 'name' ? <FieldError id="account-name-error">{failure.message}</FieldError> : null}
            </Field>
            <Field>
              <FieldLabel htmlFor="account-kind">조직 유형</FieldLabel>
              <Select value={kind} onValueChange={(next) => setKind(next as Account['kind'])}>
                <SelectTrigger id="account-kind" className="w-full"><SelectValue /></SelectTrigger>
                <SelectContent><SelectGroup>
                  <SelectItem value="internal">내부 조직</SelectItem>
                  <SelectItem value="external">외부 조직</SelectItem>
                </SelectGroup></SelectContent>
              </Select>
              <FieldDescription>{kind === 'external' ? '협력사·외부 구성원용이에요. 허용 앱 제한은 조직을 전환하거나 탈퇴해도 유지돼요.' : '기존 앱 접근 정책에 따라 이용하는 내부 구성원용이에요.'} 조직 유형은 만든 뒤 바꿀 수 없어요.</FieldDescription>
            </Field>
            <Field data-invalid={failure?.field === 'description' || undefined}>
              <FieldLabel htmlFor="account-description">설명</FieldLabel>
              <Input id="account-description" maxLength={512} value={description} onChange={(event) => setDescription(event.target.value)} aria-invalid={failure?.field === 'description'} aria-describedby={failure?.field === 'description' ? 'account-description-error' : undefined} />
              {failure?.field === 'description' ? <FieldError id="account-description-error">{failure.message}</FieldError> : null}
            </Field>
            {kind === 'external' && open ? <OrganizationAppPicker value={applicationIds} onChange={setApplicationIds} disabled={create.isPending} /> : null}
            {failure?.field === 'form' ? <Alert variant="destructive"><AlertDescription>{failure.message}</AlertDescription></Alert> : null}
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>
            취소
          </Button>
          <Button type="submit" form="create-account" disabled={create.isPending || !name.trim() || !displayName.trim()}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            추가
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ManageDialog({ accountId, onClose }: { accountId: string | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const detailKey = ['admin', 'account', accountId] as const
  const invitesKey = ['admin', 'account-invitations', accountId] as const
  const [issued, setIssued] = useState<string | null>(null)
  const [inviteRole, setInviteRole] = useState<'member' | 'admin'>('member')
  const [inviteDays, setInviteDays] = useState('7')
  const [inviteEmail, setInviteEmail] = useState('')
  const [editing, setEditing] = useState(false)
  const [search, setSearch] = useState('')

  const detail = useQuery({
    queryKey: detailKey,
    enabled: accountId !== null,
    queryFn: () => apiFetch<{ account: Account; members: Member[]; applicationIds: string[] }>(`/api/admin/accounts/${accountId}`),
  })
  const invitations = useQuery({
    queryKey: invitesKey,
    enabled: accountId !== null,
    queryFn: async () => (await apiFetch<{ invitations: Invitation[] }>(`/api/admin/accounts/${accountId}/invitations`)).invitations,
  })
  const users = useQuery({
    queryKey: ['admin', 'account-users', search],
    enabled: accountId !== null,
    queryFn: async () => (await findUsers<DirectoryUser>(search, 100)).users,
    placeholderData: keepPreviousData,
  })

  // The list behind the dialog counts members, so it is read again too.
  const refresh = () => Promise.all([detailKey, listKey].map((queryKey) => queryClient.invalidateQueries({ queryKey })))
  const refreshInvites = () => queryClient.invalidateQueries({ queryKey: invitesKey })

  const add = useMutation({
    mutationFn: (userId: string) =>
      apiFetch(`/api/admin/accounts/${accountId}/members`, { method: 'POST', body: JSON.stringify({ userId, role: 'member' }) }),
    onSuccess: refresh,
    onError: (cause: unknown) => toast.error(serverText(cause, '멤버를 추가하지 못했어요.')),
  })
  const drop = useMutation({
    mutationFn: (userId: string) => apiFetch(`/api/admin/accounts/${accountId}/members/${userId}`, { method: 'DELETE' }),
    onSuccess: refresh,
    onError: (cause: unknown) => toast.error(serverText(cause, '멤버를 내보내지 못했어요.')),
  })
  const setRole = useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: 'admin' | 'member' }) =>
      apiFetch(`/api/admin/accounts/${accountId}/members/${userId}`, { method: 'PATCH', body: JSON.stringify({ role }) }),
    onSuccess: refresh,
    onError: (cause: unknown) => toast.error(serverText(cause, '역할을 바꾸지 못했어요.')),
  })
  const invite = useMutation({
    mutationFn: () => {
      const email = inviteEmail.trim()
      return apiFetch<IssuedInvitation>(`/api/admin/accounts/${accountId}/invitations`, {
        method: 'POST',
        body: JSON.stringify({ role: inviteRole, ttlDays: Number(inviteDays), ...(email ? { email } : {}) }),
      })
    },
    onSuccess: async (result) => {
      setIssued(result.invitation.token)
      if (result.delivered === true) toast.success('초대 메일을 보냈어요.')
      else if (result.delivered === false) toast.error('메일을 보내지 못했어요. 아래 코드를 직접 전달하세요.')
      setInviteEmail('')
      await refreshInvites()
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '초대를 만들지 못했어요.')),
  })
  const revokeInvite = useMutation({
    mutationFn: (invitationId: string) => apiFetch(`/api/admin/accounts/${accountId}/invitations/by-id/${invitationId}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('초대를 취소했어요. 그 코드로는 더 이상 참여할 수 없어요.')
      await refreshInvites()
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '초대를 취소하지 못했어요.')),
  })
  const reissue = useMutation({
    mutationFn: ({ invitationId, deliverTo }: { invitationId: string; deliverTo: string | null }) =>
      apiFetch<IssuedInvitation>(`/api/admin/accounts/${accountId}/invitations/by-id/${invitationId}/reissue`, {
        method: 'POST',
        body: JSON.stringify(deliverTo ? { deliverTo } : {}),
      }),
    onSuccess: async (result) => {
      setIssued(result.invitation.token)
      toast.success(result.delivered ? '새 코드를 만들어 메일로 보냈어요.' : '새 코드를 만들었어요. 이전 코드는 쓸 수 없어요.')
      await refreshInvites()
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '다시 만들지 못했어요.')),
  })
  // The list above holds the newest hundred (or what was searched); a member outside it is looked up alone.
  const listed = new Set((users.data ?? []).map((user) => user.id))
  const found = usePeople(users.isPending ? [] : (detail.data?.members ?? []).map((member) => member.userId).filter((id) => !listed.has(id)))
  const people = new Map<string, DirectoryUser>([...(users.data ?? []).map((user) => [user.id, user] as const), ...found.people])
  const memberIds = new Set(detail.data?.members.map((member) => member.userId))
  const candidates = (users.data ?? []).filter((user) => !memberIds.has(user.id))

  // Members and pending invitations can be picked, each list on its own, for the bar at the bottom.
  const pickMembers = (detail.data?.members ?? []).map((member) => member.userId)
  const pickInvites = (invitations.data ?? []).flatMap((entry) => (entry.id && entry.status === 'pending' ? [entry.id] : []))
  usePrunePicks(accountId !== null && detail.data && !invitations.isPending ? [...pickMembers, ...pickInvites] : undefined)

  return (
    <Dialog
      open={accountId !== null}
      onOpenChange={(open) => {
        if (!open) {
          setIssued(null)
          onClose()
        }
      }}
    >
      <DialogContent
        className="sm:max-w-xl"
        onEscapeKeyDown={(event) => {
          // Esc lets go of the picks first, as it does on the page; the next Esc closes the dialog.
          if (getPicked().size) {
            event.preventDefault()
            clearPicks()
          }
        }}
      >
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2">
            {detail.data?.account.displayName ?? '조직'}
            {detail.data ? <Badge variant="outline">{ORGANIZATION_KIND_LABELS[detail.data.account.kind]}</Badge> : null}
            {detail.data ? (
              <Button variant="ghost" size="icon-sm" aria-label="조직 정보 수정" onClick={() => setEditing(true)}>
                <PencilIcon />
              </Button>
            ) : null}
          </DialogTitle>
          <DialogDescription>
            {detail.data ? <>조직 ID: <span className="font-mono">{detail.data.account.name}</span> · </> : null}
            {detail.data?.account.description || '멤버와 초대를 관리해요.'}
          </DialogDescription>
        </DialogHeader>

        {detail.error ? (
          <Alert variant="destructive">
            <AlertDescription>조직 정보를 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : detail.isPending ? (
          <Skeleton className="h-40 rounded-lg" />
        ) : (
          <div className="flex flex-col gap-6">
            {detail.data.account.kind === 'external' ? (
              <OrganizationApplications key={`${accountId}-${detail.data.applicationIds.join(',')}`} accountId={detail.data.account.id} applicationIds={detail.data.applicationIds} />
            ) : null}
            <div className="flex flex-col gap-2">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
                멤버 <Badge variant="secondary" className="tabular-nums">{detail.data.members.length}</Badge>
              </h3>
              <ItemGroup className="gap-2" data-pick-scope="members">
                {detail.data.members.map((member) => {
                  const person = people.get(member.userId)
                  return (
                    <PickItem key={member.userId} id={member.userId} label={person?.name ?? person?.email ?? member.userId} variant="outline" size="sm">
                      <ItemContent>
                        <ItemTitle>{person?.name ?? member.userId}</ItemTitle>
                        <ItemDescription>{person?.email ?? `${formatDateTime(member.grantedAt)}에 추가`}</ItemDescription>
                      </ItemContent>
                      <ItemActions>
                        <Select
                          value={member.role}
                          onValueChange={(role) => setRole.mutate({ userId: member.userId, role: role as 'admin' | 'member' })}
                        >
                          <SelectTrigger size="sm" className="w-24" aria-label={`${person?.email ?? member.userId} 역할`}>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectGroup>
                              <SelectItem value="admin">{ROLE_LABELS.admin}</SelectItem>
                              <SelectItem value="member">{ROLE_LABELS.member}</SelectItem>
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                        <ConfirmAction
                          title="이 멤버를 조직에서 내보낼까요?"
                          description="이 조직을 통해 얻은 앱 권한이 회수돼요. 외부 구성원은 다른 외부 조직에서 허용한 앱만 이용할 수 있어요."
                          details={[{ label: '멤버', value: person?.email ?? member.userId }]}
                          confirmLabel="내보내기"
                          onConfirm={() => drop.mutate(member.userId)}
                        >
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={`${person?.email ?? member.userId} 내보내기`}
                            disabled={drop.isPending}
                          >
                            <UserMinusIcon />
                          </Button>
                        </ConfirmAction>
                      </ItemActions>
                    </PickItem>
                  )
                })}
              </ItemGroup>
            </div>

            <div className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-ink">멤버 추가</h3>
              <SearchField label="추가할 사람을 이름이나 이메일로 검색" value={search} onSearch={setSearch} className="sm:max-w-none" />
              {candidates.length === 0 ? (
                <p className="text-sm text-ink-2">{search ? '찾는 사람이 없거나 이미 멤버예요.' : '추가할 수 있는 사용자가 없어요.'}</p>
              ) : (
                <ItemGroup className="gap-2">
                  {candidates.slice(0, CANDIDATES_SHOWN).map((user) => (
                    <Item key={user.id} variant="outline" size="sm">
                      <ItemContent>
                        <ItemTitle>{user.name}</ItemTitle>
                        <ItemDescription>{user.email}</ItemDescription>
                      </ItemContent>
                      <ItemActions>
                        <Button variant="outline" size="sm" disabled={add.isPending} onClick={() => add.mutate(user.id)}>
                          <PlusIcon data-icon="inline-start" />추가
                        </Button>
                      </ItemActions>
                    </Item>
                  ))}
                </ItemGroup>
              )}
              {candidates.length > CANDIDATES_SHOWN ? <p className="text-[13px] text-ink-2">더 있어요. 이름이나 이메일을 입력해 좁혀 보세요.</p> : null}
            </div>

            <div className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-ink">초대 코드</h3>
              <p className="text-[13px] text-ink-2">
                코드를 받은 사람은 로그인한 뒤 {`${window.location.origin}/accounts`} 에서 입력해 참여해요. 코드는 한 번만 쓸 수 있고, 만든 직후 한 번만 볼 수 있어요.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <Select value={inviteRole} onValueChange={(role) => setInviteRole(role as 'admin' | 'member')}>
                  <SelectTrigger size="sm" className="w-28" aria-label="초대 역할">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="member">{ROLE_LABELS.member}</SelectItem>
                      <SelectItem value="admin">{ROLE_LABELS.admin}</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Select value={inviteDays} onValueChange={setInviteDays}>
                  <SelectTrigger size="sm" className="w-28" aria-label="유효 기간">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {['1', '3', '7', '14', '30'].map((days) => (
                        <SelectItem key={days} value={days}>{days}일 동안</SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Input aria-label="초대 메일 받을 사람" type="email" className="h-[30px] w-52 rounded-sm text-[13px]" placeholder="메일로 바로 보내기 (선택)" autoComplete="off" value={inviteEmail} onChange={(event) => setInviteEmail(event.target.value)} />
                <Button variant="outline" size="sm" disabled={invite.isPending} onClick={() => invite.mutate()}>
                  {invite.isPending ? <Spinner data-icon="inline-start" /> : null}
                  초대 코드 만들기
                </Button>
              </div>
              {issued ? (
                <div className="flex items-center gap-2">
                  <code className="min-w-0 flex-1 truncate rounded-md border bg-tint px-2.5 py-1.5 font-mono text-xs">{issued}</code>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={async () => {
                      await navigator.clipboard.writeText(issued).catch(() => undefined)
                      toast.success('복사했어요.')
                    }}
                  >
                    <CopyIcon data-icon="inline-start" />복사
                  </Button>
                </div>
              ) : null}
              {(invitations.data ?? []).length > 0 ? (
                <ItemGroup className="gap-2" data-pick-scope="invitations">
                  {invitations.data!.map((entry) => {
                    const status = INVITATION_STATUS[entry.status] ?? { label: entry.status, variant: 'outline' as const }
                    const pickable = entry.id && entry.status === 'pending' ? entry.id : null
                    const body = (
                      <>
                        <ItemContent>
                          <ItemTitle>
                            <span className="font-mono text-[13px]">{entry.tokenPrefix}</span>
                            <Badge variant="outline">{ROLE_LABELS[entry.role]}</Badge>
                            <Badge variant={status.variant}>{status.label}</Badge>
                          </ItemTitle>
                          <ItemDescription>
                            {entry.status === 'pending' ? `${formatDateTime(entry.expiresAt)}까지` : formatDateTime(entry.createdAt)}
                            {entry.deliverTo ? ` · ${entry.deliverTo}${entry.deliveredAt ? '로 보냄' : ''}` : ''}
                          </ItemDescription>
                        </ItemContent>
                        {entry.id && (entry.status === 'pending' || entry.status === 'expired') ? (
                          <ItemActions>
                            <ConfirmAction
                              title="새 초대 코드를 만들까요?"
                              description="이전 코드는 바로 쓸 수 없게 되고, 같은 역할과 기간의 새 코드가 만들어져요. 받을 사람이 정해져 있으면 그 주소로 메일도 보내요."
                              details={[{ label: '이전 코드', value: entry.tokenPrefix }, ...(entry.deliverTo ? [{ label: '받는 사람', value: entry.deliverTo }] : [])]}
                              confirmLabel="새 코드 만들기"
                              onConfirm={() => reissue.mutate({ invitationId: entry.id!, deliverTo: entry.deliverTo })}
                            >
                              <Button variant="ghost" size="icon-sm" aria-label="새 코드로 다시 만들기" disabled={reissue.isPending}>
                                <RefreshCwIcon />
                              </Button>
                            </ConfirmAction>
                            {entry.status === 'pending' ? (
                              <ConfirmAction
                                title="이 초대를 취소할까요?"
                                description="취소하면 이 코드로는 참여할 수 없어요. 이미 받은 사람에게는 알려 주지 않아요."
                                details={[{ label: '코드', value: entry.tokenPrefix }, { label: '역할', value: ROLE_LABELS[entry.role] }]}
                                confirmLabel="초대 취소"
                                onConfirm={() => revokeInvite.mutate(entry.id!)}
                              >
                                <Button variant="ghost" size="icon-sm" aria-label="초대 취소" disabled={revokeInvite.isPending}>
                                  <XIcon />
                                </Button>
                              </ConfirmAction>
                            ) : null}
                          </ItemActions>
                        ) : null}
                      </>
                    )
                    return pickable ? (
                      <PickItem key={pickable} id={pickable} label={`초대 코드 ${entry.tokenPrefix}`} variant="outline" size="sm">
                        {body}
                      </PickItem>
                    ) : (
                      <Item key={entry.id ?? entry.tokenPrefix + entry.createdAt} variant="outline" size="sm">
                        {pickInvites.length ? <PickSpacer /> : null}
                        {body}
                      </Item>
                    )
                  })}
                </ItemGroup>
              ) : null}
            </div>
            {accountId !== null ? (
              <ManageBulkBar
                accountId={accountId}
                members={detail.data.members}
                invitations={invitations.data ?? []}
                people={people}
                refreshMembers={refresh}
                refreshInvites={refreshInvites}
              />
            ) : null}
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
        </DialogFooter>
        {detail.data ? <EditAccountDialog key={`${accountId}-${editing}`} open={editing} onOpenChange={setEditing} account={detail.data.account} onSaved={() => Promise.all([refresh(), queryClient.invalidateQueries({ queryKey: listKey })])} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function EditAccountDialog({ open, onOpenChange, account, onSaved }: { open: boolean; onOpenChange: (open: boolean) => void; account: Account; onSaved: () => Promise<unknown> }) {
  const [name, setName] = useState(account.name)
  const [displayName, setDisplayName] = useState(account.displayName)
  const [description, setDescription] = useState(account.description ?? '')
  const [failure, setFailure] = useState<OrganizationFormError | null>(null)
  const save = useMutation({
    mutationFn: () => apiFetch(`/api/admin/accounts/${account.id}`, { method: 'PATCH', body: JSON.stringify({ name: name.trim(), displayName: displayName.trim(), description: description.trim() }) }),
    onSuccess: async () => {
      toast.success('조직 정보를 저장했어요.')
      await onSaved()
      onOpenChange(false)
    },
    onError: (cause: unknown) => setFailure(organizationFormError(cause, '조직 정보를 저장하지 못했어요. 잠시 후 다시 시도하세요.')),
  })
  return (
    <Dialog open={open} onOpenChange={(next) => !save.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-lg">
        <form
          className="flex flex-col gap-4"
          noValidate
          onSubmit={(event) => {
            event.preventDefault()
            setFailure(null)
            save.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>조직 수정</DialogTitle>
            <DialogDescription>화면에 표시할 이름과 조직을 구분하는 ID를 각각 관리해요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field data-invalid={failure?.field === 'displayName' || undefined}>
              <FieldLabel htmlFor="edit-account-display-name">조직 이름</FieldLabel>
              <Input id="edit-account-display-name" autoComplete="off" maxLength={128} value={displayName} onChange={(event) => setDisplayName(event.target.value)} aria-invalid={failure?.field === 'displayName'} aria-describedby={failure?.field === 'displayName' ? 'edit-account-display-name-error' : 'edit-account-display-name-help'} />
              <FieldDescription id="edit-account-display-name-help">한글과 공백을 사용할 수 있어요. 이름을 바꿔도 멤버와 허용 앱은 유지돼요.</FieldDescription>
              {failure?.field === 'displayName' ? <FieldError id="edit-account-display-name-error">{failure.message}</FieldError> : null}
            </Field>
            <Field data-invalid={failure?.field === 'name' || undefined}>
              <FieldLabel htmlFor="edit-account-name">조직 ID</FieldLabel>
              <Input id="edit-account-name" autoComplete="off" spellCheck={false} maxLength={128} value={name} onChange={(event) => setName(event.target.value)} aria-invalid={failure?.field === 'name'} aria-describedby={failure?.field === 'name' ? 'edit-account-name-error' : 'edit-account-name-help'} />
              <FieldDescription id="edit-account-name-help">영문, 숫자, 점, 밑줄, 하이픈으로 입력하세요. 다른 조직과 중복할 수 없어요.</FieldDescription>
              {failure?.field === 'name' ? <FieldError id="edit-account-name-error">{failure.message}</FieldError> : null}
            </Field>
            <Field data-invalid={failure?.field === 'description' || undefined}>
              <FieldLabel htmlFor="edit-account-description">설명</FieldLabel>
              <Input id="edit-account-description" autoComplete="off" maxLength={512} value={description} onChange={(event) => setDescription(event.target.value)} aria-invalid={failure?.field === 'description'} aria-describedby={failure?.field === 'description' ? 'edit-account-description-error' : undefined} />
              {failure?.field === 'description' ? <FieldError id="edit-account-description-error">{failure.message}</FieldError> : null}
            </Field>
          </FieldGroup>
          {failure?.field === 'form' ? <Alert variant="destructive"><AlertDescription>{failure.message}</AlertDescription></Alert> : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={() => onOpenChange(false)}>취소</Button>
            <Button type="submit" disabled={save.isPending || !name.trim() || !displayName.trim()}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
