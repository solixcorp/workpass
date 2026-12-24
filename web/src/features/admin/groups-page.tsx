import { ConfirmAction } from '@/components/confirm-dialog'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, TagsIcon, Trash2Icon, UserMinusIcon, UsersIcon } from 'lucide-react'
import { Link } from '@tanstack/react-router'
import { useMemo, useState, type FormEvent, type ReactNode } from 'react'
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
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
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
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'
import { AttributesDialog, type AttributeTarget } from './attributes-dialog'
import { formatDateTime } from '@/lib/format'
import { PickAllHead, PickCheckbox, usePickRow, usePrunePicks } from '@/components/pick'
import { clearPicks, enterScope, getPicked, setPicked, unpick, usePicked, useSelectAll } from '@/lib/selection'
import { GroupsBulkBar, MembersBulkBar, type BulkMember } from './groups-bulk-bar'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useAdminAccess } from '@/lib/use-admin-access'
import { GroupRulesSection } from './group-rules-section'
import { directoryGroupsQuery, groupDetailQuery, MEMBER_LIMIT, serverText, usePeople, useUrlValue, type Group } from './people-data'
import { matchesText, memberCount } from './list-logic'
import { findUsers } from './list-data'
import { Day, OpenRow, RowMenu, SearchField } from './list-parts'

type DirectoryUser = { id: string; name: string; email: string }

const groupsKey = directoryGroupsQuery.queryKey

/** Rows of the member dialog shown at first; more come with a button, since every name is a request. */
const MEMBERS_SHOWN = 50
/** People offered to add at once; typing narrows them down. */
const CANDIDATES_SHOWN = 8

/**
 * Groups. The full administrator manages them and the rules that fill them; every other role reads the
 * list and its members, and has no rules tab because the server keeps the rules from them.
 */
export function GroupsPage() {
  const { can } = useAdminAccess()
  const canEdit = can('POST', '/api/admin/directory-groups')
  const canSeeRules = can('GET', '/api/admin/group-rules')
  const [tab, setTab] = useUrlValue('tab')
  const view = canSeeRules && tab === 'rules' ? 'rules' : 'groups'
  const [createOpen, setCreateOpen] = useState(false)
  const [createRuleOpen, setCreateRuleOpen] = useState(false)

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="그룹"
        description={canEdit ? '앱을 쓸 사람을 묶어서 관리해요. 직접 넣거나, 규칙으로 자동으로 넣을 수 있어요.' : '앱을 쓸 사람을 묶어 둔 그룹과 멤버를 볼 수 있어요.'}
        actions={
          !canEdit ? undefined : view === 'rules' ? (
            <Button onClick={() => setCreateRuleOpen(true)}>
              <PlusIcon data-icon="inline-start" />규칙 추가
            </Button>
          ) : (
            <Button onClick={() => setCreateOpen(true)}>
              <PlusIcon data-icon="inline-start" />그룹 추가
            </Button>
          )
        }
      />

      {canSeeRules ? (
        <Tabs
          value={view}
          onValueChange={(next) => {
            clearPicks()
            setTab(next === 'rules' ? 'rules' : undefined)
          }}
          className="gap-6"
        >
          <TabsList>
            <TabsTrigger value="groups">그룹 목록</TabsTrigger>
            <TabsTrigger value="rules">자동 배정 규칙</TabsTrigger>
          </TabsList>
          <TabsContent value="groups">
            <GroupList canEdit={canEdit} onCreate={() => setCreateOpen(true)} />
          </TabsContent>
          <TabsContent value="rules">
            <GroupRulesSection createOpen={createRuleOpen} onCreateOpenChange={setCreateRuleOpen} />
          </TabsContent>
        </Tabs>
      ) : (
        <GroupList canEdit={canEdit} onCreate={() => setCreateOpen(true)} />
      )}

      {canEdit ? <CreateGroupDialog open={createOpen} onOpenChange={setCreateOpen} /> : null}
    </div>
  )
}

function GroupList({ canEdit, onCreate }: { canEdit: boolean; onCreate: () => void }) {
  const queryClient = useQueryClient()
  const [openId, setOpenId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Group | null>(null)
  const [attrTarget, setAttrTarget] = useState<AttributeTarget | null>(null)
  const { data, isPending, error } = useQuery(directoryGroupsQuery)

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/directory-groups/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      setPendingDelete(null)
      toast.success('그룹을 삭제했어요.')
      await queryClient.invalidateQueries({ queryKey: groupsKey })
    },
    onError: (cause: unknown) => {
      setPendingDelete(null)
      toast.error(serverText(cause, '그룹을 삭제하지 못했어요.'))
    },
  })

  const [term = '', setTerm] = useUrlValue('q')
  const groups = useMemo(() => data?.groups ?? [], [data])
  const shown = useMemo(() => groups.filter((group) => matchesText(term, group.name, group.description)), [groups, term])
  const ids = useMemo(() => shown.map((group) => group.id), [shown])
  useSelectAll(() => (canEdit ? ids : []))
  // While a group's member dialog is open its members are what is picked; closing it lets them go here.
  usePrunePicks(data && openId === null ? ids : undefined)

  // One list is picked at a time: opening a group's members starts over.
  const openMembers = (id: string) => {
    clearPicks()
    setOpenId(id)
  }

  return (
    <>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>그룹 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <div className="flex flex-col gap-2">
          {Array.from({ length: 4 }, (_, index) => (
            <Skeleton key={index} className="h-12 rounded-md" />
          ))}
        </div>
      ) : groups.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>그룹이 없어요</EmptyTitle>
            <EmptyDescription>{canEdit ? '그룹을 만들면 앱 접근 정책에서 사용할 수 있어요.' : '최고 관리자가 그룹을 만들면 여기에 보여요.'}</EmptyDescription>
          </EmptyHeader>
          {canEdit ? (
            <EmptyContent>
              <Button variant="outline" onClick={onCreate}>
                <PlusIcon data-icon="inline-start" />그룹 추가
              </Button>
            </EmptyContent>
          ) : null}
        </Empty>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SearchField label="이름이나 설명으로 검색" value={term} onSearch={(text) => setTerm(text || undefined)} />
            <span className="text-[13px] text-ink-2 tabular-nums" aria-live="polite">
              {term ? `${groups.length}개 중 ${shown.length}개` : `${groups.length}개`}
            </span>
          </div>
          {shown.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>찾는 그룹이 없어요</EmptyTitle>
                <EmptyDescription>검색어를 바꿔 보세요.</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {canEdit ? <PickAllHead ids={ids} label="그룹 모두 선택" /> : null}
                  <TableHead>이름</TableHead>
                  <TableHead className="max-sm:hidden">설명</TableHead>
                  <TableHead className="w-px text-right">멤버</TableHead>
                  <TableHead className="max-md:hidden">만든 날짜</TableHead>
                  {canEdit ? (
                    <TableHead className="w-px">
                      <span className="sr-only">더 보기</span>
                    </TableHead>
                  ) : null}
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((group) => (
                  <OpenRow key={group.id} pickable={canEdit} id={group.id} label={group.name} onOpen={() => openMembers(group.id)}>
                    <TableCell className="max-sm:w-full max-sm:max-w-0">
                      <button type="button" className="block max-w-full truncate font-medium text-ink underline-offset-4 hover:underline" onClick={() => openMembers(group.id)}>
                        {group.name}
                      </button>
                      {group.description ? <span className="block truncate text-xs text-ink-2 sm:hidden">{group.description}</span> : null}
                    </TableCell>
                    <TableCell className="w-full max-w-0 truncate text-ink-2 max-sm:hidden">{group.description || '—'}</TableCell>
                    <TableCell className="w-px text-right text-ink-2 tabular-nums">{memberCount(group)}</TableCell>
                    <TableCell className="text-ink-2 max-md:hidden">
                      <Day value={group.createdAt} />
                    </TableCell>
                    {canEdit ? (
                      <TableCell className="w-px text-right">
                        <RowMenu label={group.name}>
                          <DropdownMenuItem onSelect={() => openMembers(group.id)}>
                            <UsersIcon />
                            멤버 관리
                          </DropdownMenuItem>
                          <DropdownMenuItem onSelect={() => setAttrTarget({ type: 'group', id: group.id, label: group.name })}>
                            <TagsIcon />
                            속성
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(group)}>
                            <Trash2Icon />
                            삭제
                          </DropdownMenuItem>
                        </RowMenu>
                      </TableCell>
                    ) : null}
                  </OpenRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      )}

      {openId ? <MembersDialog key={openId} groupId={openId} canEdit={canEdit} onClose={() => setOpenId(null)} /> : null}

      {canEdit ? (
        <>
          <AttributesDialog target={attrTarget} onClose={() => setAttrTarget(null)} />
          <AlertDialog open={pendingDelete !== null} onOpenChange={(open) => !open && setPendingDelete(null)}>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{pendingDelete?.name} 그룹을 삭제할까요?</AlertDialogTitle>
                <AlertDialogDescription>
                  멤버 목록과 그룹 속성이 함께 지워져요. 이 그룹을 조건으로 쓰는 앱 접근 정책은 그룹이 없어진 상태로 남아요.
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
          <GroupsBulkBar groups={shown} />
        </>
      ) : null}
    </>
  )
}

function CreateGroupDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [failure, setFailure] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      apiFetch('/api/admin/directory-groups', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), description: description.trim() }),
      }),
    onSuccess: async () => {
      toast.success('그룹을 만들었어요.')
      setName('')
      setDescription('')
      setFailure(null)
      onOpenChange(false)
      await queryClient.invalidateQueries({ queryKey: groupsKey })
    },
    onError: (cause: unknown) => {
      if (cause instanceof ApiError && cause.status === 409) setFailure('같은 이름의 그룹이 이미 있어요.')
      else if (cause instanceof ApiError && cause.status === 400) setFailure('이름은 영문, 숫자, 점, 밑줄, 하이픈으로 64자까지 쓸 수 있어요.')
      else setFailure(serverText(cause, '그룹을 만들지 못했어요.'))
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !create.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>그룹 추가</DialogTitle>
          <DialogDescription>앱 접근 정책과 토큰 클레임에서 쓰는 그룹이에요.</DialogDescription>
        </DialogHeader>
        <form id="create-group" onSubmit={submit} noValidate>
          <FieldGroup>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel htmlFor="group-name">이름</FieldLabel>
              <Input id="group-name" autoComplete="off" spellCheck={false} maxLength={64} value={name} onChange={(event) => setName(event.target.value)} />
              <FieldDescription>영문, 숫자, 점, 밑줄, 하이픈. 예: engineering</FieldDescription>
              {failure ? <FieldError>{failure}</FieldError> : null}
            </Field>
            <Field>
              <FieldLabel htmlFor="group-description">설명</FieldLabel>
              <Input id="group-description" maxLength={512} value={description} onChange={(event) => setDescription(event.target.value)} />
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>
            취소
          </Button>
          <Button type="submit" form="create-group" disabled={create.isPending || !name.trim()}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            추가
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function MembersDialog({ groupId, canEdit, onClose }: { groupId: string; canEdit: boolean; onClose: () => void }) {
  const queryClient = useQueryClient()
  const { can } = useAdminAccess()
  // An app administrator may read who belongs by id only: no names, so no list of people either.
  const canSeePeople = can('GET', '/api/admin/users/id/detail')
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(MEMBERS_SHOWN)

  const detail = useQuery(groupDetailQuery(groupId))
  const members = detail.data?.members
  const shown = canSeePeople ? (members ?? []).slice(0, limit) : []
  const { people, pending } = usePeople(shown.map((member) => member.userId))

  const users = useQuery({
    queryKey: ['admin', 'group-users', search],
    enabled: canEdit,
    queryFn: async () => (await findUsers<DirectoryUser>(search, 100)).users,
    placeholderData: keepPreviousData,
  })

  // The list behind the dialog counts members, so it is read again too.
  const refresh = () => Promise.all([['admin', 'group', groupId], groupsKey].map((queryKey) => queryClient.invalidateQueries({ queryKey })))

  const add = useMutation({
    mutationFn: (userId: string) =>
      apiFetch(`/api/admin/directory-groups/${groupId}/members`, { method: 'POST', body: JSON.stringify({ userId }) }),
    onError: (cause: unknown) =>
      toast.error(cause instanceof ApiError && cause.status === 409 ? '이미 이 그룹의 멤버예요.' : serverText(cause, '멤버를 추가하지 못했어요.')),
    onSettled: refresh,
  })

  const drop = useMutation({
    mutationFn: (userId: string) =>
      apiFetch(`/api/admin/directory-groups/${groupId}/members/${userId}`, { method: 'DELETE' }),
    onError: (cause: unknown) => toast.error(serverText(cause, '멤버를 내보내지 못했어요.')),
    onSettled: refresh,
  })

  const memberOrder = useMemo(() => members?.map((member) => member.userId) ?? [], [members])
  const memberIds = new Set(memberOrder)
  const candidates = (users.data ?? []).filter((user) => !memberIds.has(user.id))
  const bulkMembers: BulkMember[] = (members ?? []).map((member) => {
    const user = people.get(member.userId)
    return { userId: member.userId, name: user?.name ?? null, email: user?.email ?? null }
  })
  // Picks of members who left the group (taken out here, or elsewhere) go with them.
  usePrunePicks(members ? memberOrder : undefined)

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        className="sm:max-w-lg"
        // The page's pick keys stand aside while a dialog is open, so the member list keeps its own:
        // Esc lets the picks go before it closes the dialog, ⌘A/Ctrl+A picks every member.
        onEscapeKeyDown={(event) => {
          if (memberOrder.some((id) => getPicked().has(id))) {
            event.preventDefault()
            unpick(memberOrder)
          }
        }}
        onKeyDown={(event) => {
          if (!canEdit || !(event.metaKey || event.ctrlKey) || event.shiftKey || event.altKey || event.key.toLowerCase() !== 'a' || !memberOrder.length) return
          const target = event.target instanceof Element ? event.target : null
          if (target?.closest('input, textarea, [role="alertdialog"]')) return
          event.preventDefault()
          window.getSelection()?.removeAllRanges()
          enterScope(event.currentTarget.querySelector('[data-pick-scope="group-members"]'))
          setPicked(memberOrder)
        }}
      >
        <DialogHeader>
          <DialogTitle>{detail.data?.group.name ?? '그룹'} 멤버</DialogTitle>
          <DialogDescription>{detail.data?.group.description || (canEdit ? '멤버를 추가하거나 내보내요.' : '이 그룹에 속한 사용자예요.')}</DialogDescription>
        </DialogHeader>

        {detail.error ? (
          <Alert variant="destructive">
            <AlertDescription>그룹 정보를 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : detail.isPending ? (
          <Skeleton className="h-32 rounded-lg" />
        ) : (
          <div className="flex flex-col gap-5">
            <div data-pick-scope="group-members" className="flex flex-col gap-2">
              <div className={canEdit && memberOrder.length ? 'flex items-center gap-2.5 pl-3' : 'flex items-center'}>
                {canEdit && memberOrder.length ? <PickAllMembers ids={memberOrder} /> : null}
                <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
                  현재 멤버 <Badge variant="secondary" className="tabular-nums">{memberOrder.length}{memberOrder.length >= MEMBER_LIMIT ? '+' : ''}</Badge>
                </h3>
              </div>
              {memberOrder.length === 0 ? (
                <p className="text-sm text-ink-2">아직 멤버가 없어요.</p>
              ) : !canSeePeople ? (
                <p className="text-sm text-ink-2">앱 관리자 역할로는 멤버 수만 볼 수 있어요. 누가 있는지는 최고 관리자에게 물어보세요.</p>
              ) : (
                <ItemGroup className="gap-2">
                  {shown.map((member) => {
                    const user = people.get(member.userId)
                    const label = user?.email ?? member.userId
                    const byRule = member.grantedBy === 'group-rule'
                    return (
                      <MemberItem key={member.userId} id={member.userId} label={user?.name ?? label} pickable={canEdit}>
                        <ItemContent className="min-w-0">
                          {user ? (
                            <>
                              <ItemTitle>
                                <Link to="/admin/users/$id" params={{ id: member.userId }} className="underline-offset-4 hover:underline">{user.name}</Link>
                                {byRule ? <Badge variant="outline">자동 배정</Badge> : null}
                              </ItemTitle>
                              <ItemDescription>{user.email}</ItemDescription>
                            </>
                          ) : pending > 0 ? (
                            <Skeleton className="h-10 w-40 rounded-md" />
                          ) : (
                            <>
                              <ItemTitle>정보를 불러오지 못한 사용자</ItemTitle>
                              <ItemDescription>{formatDateTime(member.grantedAt)}에 추가</ItemDescription>
                            </>
                          )}
                        </ItemContent>
                        {canEdit ? (
                          <ItemActions>
                            <ConfirmAction
                              title="이 멤버를 그룹에서 뺄까요?"
                              description={
                                byRule
                                  ? '이 그룹으로 받던 앱 접근과 권한이 바로 사라져요. 자동 배정 규칙이 넣은 멤버라서, 규칙 조건에 계속 맞으면 5분 안에 다시 들어와요. 계속 빼 두려면 규칙에서 제외하세요.'
                                  : '이 그룹으로 받던 앱 접근과 권한이 바로 사라져요.'
                              }
                              details={[{ label: '멤버', value: label }]}
                              confirmLabel="빼기"
                              onConfirm={() => drop.mutate(member.userId)}
                            >
                              <Button variant="destructive-ghost" size="icon-sm" aria-label={`${label} 내보내기`} disabled={drop.isPending}>
                                <UserMinusIcon />
                              </Button>
                            </ConfirmAction>
                          </ItemActions>
                        ) : null}
                      </MemberItem>
                    )
                  })}
                </ItemGroup>
              )}
              {canSeePeople && memberOrder.length > limit ? (
                <Button variant="outline" size="sm" className="self-start" onClick={() => setLimit(limit + MEMBERS_SHOWN)}>
                  {Math.min(MEMBERS_SHOWN, memberOrder.length - limit)}명 더 보기
                </Button>
              ) : null}
              {memberOrder.length >= MEMBER_LIMIT ? <p className="text-[13px] text-ink-2">멤버가 많아 먼저 들어온 {MEMBER_LIMIT}명까지만 볼 수 있어요.</p> : null}
            </div>

            {canEdit ? (
              <div className="flex flex-col gap-2">
                <h3 className="text-sm font-semibold text-ink">멤버 추가</h3>
                <SearchField label="추가할 사람을 이름이나 이메일로 검색" value={search} onSearch={setSearch} className="sm:max-w-none" />
                {users.error ? (
                  <Alert variant="destructive">
                    <AlertDescription>추가할 사용자를 불러오지 못했어요.</AlertDescription>
                  </Alert>
                ) : users.isPending ? (
                  <Skeleton className="h-14 rounded-lg" />
                ) : candidates.length === 0 ? (
                  <p className="text-sm text-ink-2">{search ? '찾는 사람이 없거나 이미 멤버예요.' : '추가할 수 있는 사용자가 없어요.'}</p>
                ) : (
                  <ItemGroup className="gap-2">
                    {candidates.slice(0, CANDIDATES_SHOWN).map((user) => (
                      <Item key={user.id} variant="outline" size="sm" role="listitem">
                        <ItemContent>
                          <ItemTitle>{user.name}</ItemTitle>
                          <ItemDescription>{user.email}</ItemDescription>
                        </ItemContent>
                        <ItemActions>
                          <Button variant="outline" size="sm" aria-label={`${user.email} 추가`} disabled={add.isPending} onClick={() => add.mutate(user.id)}>
                            <PlusIcon data-icon="inline-start" />추가
                          </Button>
                        </ItemActions>
                      </Item>
                    ))}
                  </ItemGroup>
                )}
                {candidates.length > CANDIDATES_SHOWN ? <p className="text-[13px] text-ink-2">더 있어요. 이름이나 이메일을 입력해 좁혀 보세요.</p> : null}
              </div>
            ) : null}
          </div>
        )}
        {canEdit && detail.data ? <MembersBulkBar groupId={detail.data.group.id} groupName={detail.data.group.name} members={bulkMembers} /> : null}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** One member in the dialog, pickable like a row of the page's lists (checkbox, ⌘/Ctrl or Shift click) by those who may take members out. */
function MemberItem({ id, label, pickable, children }: { id: string; label: string; pickable: boolean; children: ReactNode }) {
  const pick = usePickRow(id)
  return (
    <Item variant="muted" size="sm" role="listitem" {...(pickable ? pick : {})}>
      {/* Out at all times, under the one that picks everybody. */}
      {pickable ? <PickCheckbox id={id} label={label} className="opacity-100!" /> : null}
      {children}
    </Item>
  )
}

/** Picks every member of the group, or lets them all go. */
function PickAllMembers({ ids }: { ids: readonly string[] }) {
  const picked = usePicked()
  const count = ids.filter((id) => picked.has(id)).length
  const all = count === ids.length
  return (
    <Checkbox
      checked={all ? true : count ? 'indeterminate' : false}
      aria-label="멤버 모두 선택"
      onClick={(event) => {
        event.preventDefault()
        enterScope(event.currentTarget)
        if (all) unpick(ids)
        else setPicked(new Set([...getPicked(), ...ids]))
      }}
    />
  )
}
