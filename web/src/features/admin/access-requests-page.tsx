import { ConfirmAction } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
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
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ApiError, apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { formatDuration, STATUS_LABELS, subjectLabel } from '@/lib/access-requests'
import { formatDateTime } from '@/lib/format'
import { PickAllHead, PickItem, PickRow, usePrunePicks, useSelectAllOf } from '@/components/pick'
import { AccessRequestsBulkBar } from './access-requests-bulk-bar'
import { IgaCampaignsSection, IgaWorkflowsSection } from './iga-governance-section'

export type Rule = { id: string; name: string; minReviewers: number; minReviewersPerGroup: boolean; notifyMode: 'all' | 'random'; reviewerUsers: string[]; reviewerGroups: string[] }
export type Binding = {
  id: string
  subject: string
  ruleId: string
  pendingExpirySeconds: number
  maxGrantedExpirySeconds: number
}
export type AdminRequest = {
  id: string
  subject: string
  userId: string
  status: keyof typeof STATUS_LABELS
  justification: string
  grantedExpiresAt: string | null
  createdAt: string
}
type Group = { id: string; name: string }
type UserRow = { id: string; name: string; email: string }

const rulesKey = ['admin', 'request-rules'] as const
const bindingsKey = ['admin', 'request-bindings'] as const
const requestsKey = ['admin', 'access-requests'] as const

function message(cause: unknown, fallback: string) {
  return cause instanceof ApiError ? cause.message : fallback
}

export function AccessRequestsAdminPage() {
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader title="접근 요청 관리" description="검토 규칙을 정하고, 요청을 받을 앱을 연결하고, 들어온 요청을 살펴봐요." />
      <Tabs defaultValue="requests" className="gap-6">
        <div className="overflow-x-auto">
          <TabsList aria-label="접근 요청 관리" className="max-w-none whitespace-nowrap">
            <TabsTrigger value="requests">접근 요청 · 규칙</TabsTrigger>
            <TabsTrigger value="workflows">다단계 결재 · ChatOps</TabsTrigger>
            <TabsTrigger value="certifications">정기 권한 감사 캠페인</TabsTrigger>
          </TabsList>
        </div>
        <TabsContent value="requests"><AccessRequestsSections /></TabsContent>
        <TabsContent value="workflows"><IgaWorkflowsSection /></TabsContent>
        <TabsContent value="certifications"><IgaCampaignsSection /></TabsContent>
      </Tabs>
    </div>
  )
}

function AccessRequestsSections() {
  const queryClient = useQueryClient()
  const rules = useRules()
  const bindings = useBindings()
  const requests = useAdminRequests()

  // Three pickable lists, each on its own: rules, app bindings, and approved requests (the only ones that can be revoked).
  const revocable = (requests.data ?? []).filter((request) => request.status === 'approved')
  const lists = [(rules.data ?? []).map((rule) => rule.id), (bindings.data ?? []).map((binding) => binding.id), revocable.map((request) => request.id)]
  useSelectAllOf(lists)
  usePrunePicks(!rules.isPending && !bindings.isPending && !requests.isPending ? lists.flat() : undefined)

  return (
    <div className="flex flex-col gap-8">
      <RulesSection />
      <BindingsSection />
      <RequestsSection />
      <AccessRequestsBulkBar
        rules={rules.data ?? []}
        bindings={bindings.data ?? []}
        requests={revocable}
        refresh={{
          rules: () => queryClient.invalidateQueries({ queryKey: rulesKey }),
          bindings: () => queryClient.invalidateQueries({ queryKey: bindingsKey }),
          requests: () => queryClient.invalidateQueries({ queryKey: requestsKey }),
        }}
      />
    </div>
  )
}

function useRules() {
  return useQuery({
    queryKey: rulesKey,
    queryFn: async () => (await apiFetch<{ rules: Rule[] }>('/api/admin/access-request-rules')).rules,
  })
}

function useBindings() {
  return useQuery({
    queryKey: bindingsKey,
    queryFn: async () => (await apiFetch<{ bindings: Binding[] }>('/api/admin/access-request-bindings')).bindings,
  })
}

function useAdminRequests() {
  return useQuery({
    queryKey: requestsKey,
    queryFn: async () => (await apiFetch<{ requests: AdminRequest[] }>('/api/admin/access-requests')).requests,
  })
}

function RulesSection() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useRules()
  const [createOpen, setCreateOpen] = useState(false)

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/access-request-rules/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('규칙을 삭제했어요.')
      await queryClient.invalidateQueries({ queryKey: rulesKey })
    },
    onError: (cause: unknown) => toast.error(message(cause, '규칙이 앱에 연결돼 있으면 삭제할 수 없어요.')),
  })

  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">검토 규칙</h2>
          <p className="text-[13px] text-ink-2">누가, 몇 명이 요청을 승인하는지 정해요.</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
          <PlusIcon data-icon="inline-start" />규칙 추가
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>규칙을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : data!.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>검토 규칙이 없어요</EmptyTitle>
            <EmptyDescription>규칙을 만들고 앱에 연결하면 사용자가 그 앱의 접근을 요청할 수 있어요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <ItemGroup className="gap-2" data-pick-scope="rules">
          {data!.map((rule) => (
            <PickItem key={rule.id} id={rule.id} label={rule.name} variant="outline">
              <ItemContent>
                <ItemTitle>{rule.name}</ItemTitle>
                <ItemDescription>
                  검토자 {rule.reviewerUsers.length}명 · 그룹 {rule.reviewerGroups.length}개 · {rule.minReviewersPerGroup ? `각 그룹에서 ${rule.minReviewers}명 승인 필요` : `전체 ${rule.minReviewers}명 승인 필요`}
                </ItemDescription>
              </ItemContent>
              <ItemActions>
                <ConfirmAction
                  title="이 규칙을 삭제할까요?"
                  description="이 규칙에 연결된 앱은 접근 요청을 받을 수 없게 돼요. 이미 대기 중인 요청은 남을 수 있어요."
                  details={[{ label: '규칙', value: rule.name }]}
                  confirmLabel="삭제"
                  onConfirm={() => remove.mutate(rule.id)}
                >
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`${rule.name} 삭제`}
                    disabled={remove.isPending}
                  >
                    <Trash2Icon />
                  </Button>
                </ConfirmAction>
              </ItemActions>
            </PickItem>
          ))}
        </ItemGroup>
      )}
      <CreateRuleDialog open={createOpen} onOpenChange={setCreateOpen} />
    </section>
  )
}

function CreateRuleDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [min, setMin] = useState('1')
  const [perGroup, setPerGroup] = useState(false)
  const [users, setUsers] = useState<string[]>([])
  const [groups, setGroups] = useState<string[]>([])
  const [failure, setFailure] = useState<string | null>(null)

  const userList = useQuery({
    queryKey: ['admin', 'request-users'],
    enabled: open,
    queryFn: async () => {
      const result = await authClient.admin.listUsers({ query: { limit: 100, sortBy: 'createdAt', sortDirection: 'desc' } })
      if (result.error) throw new Error('users')
      return (result.data as { users: UserRow[] }).users
    },
  })
  const groupList = useQuery({
    queryKey: ['admin', 'groups'],
    enabled: open,
    queryFn: () => apiFetch<{ groups: Group[] }>('/api/admin/directory-groups?limit=100'),
  })

  const create = useMutation({
    mutationFn: () =>
      apiFetch('/api/admin/access-request-rules', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), minReviewers: Number(min), minReviewersPerGroup: perGroup, reviewerUsers: users, reviewerGroups: groups }),
      }),
    onSuccess: async () => {
      toast.success('규칙을 만들었어요.')
      setName('')
      setMin('1')
      setPerGroup(false)
      setUsers([])
      setGroups([])
      setFailure(null)
      onOpenChange(false)
      await queryClient.invalidateQueries({ queryKey: rulesKey })
    },
    onError: (cause: unknown) => setFailure(message(cause, '규칙을 만들지 못했어요.')),
  })

  const toggle = (list: string[], set: (next: string[]) => void, id: string, on: boolean) =>
    set(on ? [...list, id] : list.filter((entry) => entry !== id))

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (users.length + groups.length === 0) {
      setFailure('검토자나 검토 그룹을 하나 이상 고르세요.')
      return
    }
    if (perGroup && groups.length === 0) {
      setFailure('그룹별 승인을 사용하려면 검토 그룹을 하나 이상 고르세요.')
      return
    }
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !create.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>검토 규칙 추가</DialogTitle>
          <DialogDescription>요청자는 자기 요청을 검토할 수 없어요.</DialogDescription>
        </DialogHeader>
        <form id="create-rule" onSubmit={submit} noValidate className="max-h-[60vh] overflow-y-auto pr-1">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="rule-name">이름</FieldLabel>
              <Input id="rule-name" autoComplete="off" spellCheck={false} maxLength={64} value={name} onChange={(event) => setName(event.target.value)} />
              <FieldDescription>영문, 숫자, 점, 밑줄, 하이픈. 예: it-approvers</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="rule-min">{perGroup ? '그룹마다 필요한 승인 수' : '전체 필요한 승인 수'}</FieldLabel>
              <Select value={min} onValueChange={setMin}>
                <SelectTrigger id="rule-min" className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {[1, 2, 3, 4, 5].map((count) => (
                      <SelectItem key={count} value={String(count)}>
                        {count}명
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field orientation="horizontal">
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <FieldLabel htmlFor="rule-per-group">모든 검토 그룹의 승인 필요</FieldLabel>
                <FieldDescription>선택한 그룹마다 정한 인원이 승인해야 해요. 직접 지정한 검토자의 승인만으로는 충족되지 않아요.</FieldDescription>
                {perGroup ? <FieldDescription>여러 그룹에 속한 검토자의 승인은 각 소속 그룹에 반영돼요.</FieldDescription> : null}
              </div>
              <Switch id="rule-per-group" checked={perGroup} onCheckedChange={setPerGroup} />
            </Field>
            <FieldSet>
              <FieldLegend variant="label">검토 그룹</FieldLegend>
              {(groupList.data?.groups ?? []).length === 0 ? (
                <FieldDescription>그룹이 없어요.</FieldDescription>
              ) : (
                groupList.data!.groups.map((group) => (
                  <Item key={group.id} variant="outline" size="sm">
                    <ItemContent>
                      <ItemTitle>{group.name}</ItemTitle>
                    </ItemContent>
                    <ItemActions>
                      <Switch aria-label={`${group.name} 그룹을 검토자로`} checked={groups.includes(group.id)} onCheckedChange={(on) => toggle(groups, setGroups, group.id, on)} />
                    </ItemActions>
                  </Item>
                ))
              )}
            </FieldSet>
            <FieldSet>
              <FieldLegend variant="label">검토자</FieldLegend>
              {(userList.data ?? []).map((user) => (
                <Item key={user.id} variant="outline" size="sm">
                  <ItemContent>
                    <ItemTitle>{user.name}</ItemTitle>
                    <ItemDescription>{user.email}</ItemDescription>
                  </ItemContent>
                  <ItemActions>
                    <Switch aria-label={`${user.email}을 검토자로`} checked={users.includes(user.id)} onCheckedChange={(on) => toggle(users, setUsers, user.id, on)} />
                  </ItemActions>
                </Item>
              ))}
            </FieldSet>
            {failure ? (
              <Field data-invalid>
                <FieldError>{failure}</FieldError>
              </Field>
            ) : null}
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>
            취소
          </Button>
          <Button type="submit" form="create-rule" disabled={create.isPending || !name.trim()}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            추가
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function BindingsSection() {
  const queryClient = useQueryClient()
  const rules = useRules()
  const { data, isPending, error } = useBindings()
  const [createOpen, setCreateOpen] = useState(false)

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/access-request-bindings/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('요청 설정을 해제했어요.')
      await queryClient.invalidateQueries({ queryKey: bindingsKey })
    },
    onError: () => toast.error('해제하지 못했어요.'),
  })

  const ruleName = (id: string) => rules.data?.find((rule) => rule.id === id)?.name ?? '—'

  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">요청을 받는 앱</h2>
          <p className="text-[13px] text-ink-2">규칙을 앱에 연결하면 사용자의 접근 요청 화면에 그 앱이 나타나요.</p>
        </div>
        <Button variant="outline" size="sm" disabled={(rules.data ?? []).length === 0} onClick={() => setCreateOpen(true)}>
          <PlusIcon data-icon="inline-start" />앱 연결
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>연결된 앱을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : data!.length === 0 ? (
        <p className="py-8 text-center text-sm text-ink-2">연결된 앱이 없어요.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={data!.map((binding) => binding.id)} label="연결된 앱 모두 선택" />
              <TableHead>앱</TableHead>
              <TableHead>규칙</TableHead>
              <TableHead>최대 사용 기간</TableHead>
              <TableHead>검토 대기</TableHead>
              <TableHead className="w-12" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {data!.map((binding) => (
              <PickRow key={binding.id} id={binding.id} label={binding.subject}>
                <TableCell className="font-mono text-xs">{binding.subject}</TableCell>
                <TableCell>{ruleName(binding.ruleId)}</TableCell>
                <TableCell className="tabular-nums">{formatDuration(binding.maxGrantedExpirySeconds)}</TableCell>
                <TableCell className="tabular-nums">{formatDuration(binding.pendingExpirySeconds)}</TableCell>
                <TableCell>
                  <ConfirmAction
                    title="이 연결을 해제할까요?"
                    description="이 앱은 더 이상 이 규칙으로 접근 요청을 받지 않아요."
                    details={[{ label: '앱', value: binding.subject }, { label: '규칙', value: ruleName(binding.ruleId) }]}
                    confirmLabel="해제"
                    onConfirm={() => remove.mutate(binding.id)}
                  >
                    <Button variant="ghost" size="icon-sm" aria-label={`${binding.subject} 연결 해제`}>
                      <Trash2Icon />
                    </Button>
                  </ConfirmAction>
                </TableCell>
              </PickRow>
            ))}
          </TableBody>
        </Table>
      )}
      <CreateBindingDialog open={createOpen} onOpenChange={setCreateOpen} rules={rules.data ?? []} />
    </section>
  )
}

function CreateBindingDialog({
  open,
  onOpenChange,
  rules,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  rules: Rule[]
}) {
  const queryClient = useQueryClient()
  const [subject, setSubject] = useState('')
  const [ruleId, setRuleId] = useState('')
  const [maxHours, setMaxHours] = useState('24')
  const [failure, setFailure] = useState<string | null>(null)

  const apps = useQuery({
    queryKey: ['admin', 'applications'],
    enabled: open,
    queryFn: async () => (await apiFetch<{ applications: Array<{ slug: string; name: string }> }>('/api/admin/applications')).applications,
  })

  const create = useMutation({
    mutationFn: () =>
      apiFetch('/api/admin/access-request-bindings', {
        method: 'POST',
        body: JSON.stringify({ subject, ruleId, maxGrantedExpirySeconds: Number(maxHours) * 3600 }),
      }),
    onSuccess: async () => {
      toast.success('앱을 연결했어요.')
      setSubject('')
      setFailure(null)
      onOpenChange(false)
      await queryClient.invalidateQueries({ queryKey: bindingsKey })
    },
    onError: (cause: unknown) => setFailure(message(cause, '연결하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    const hours = Number(maxHours)
    if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
      setFailure('최대 사용 기간은 1시간에서 720시간(30일) 사이로 입력하세요.')
      return
    }
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !create.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>요청을 받을 앱 연결</DialogTitle>
          <DialogDescription>승인되면 정한 기간 동안만 앱을 열 수 있어요. 앱 접근 정책의 그룹 제한을 넘어서는 일시 허용이에요.</DialogDescription>
        </DialogHeader>
        <form id="create-binding" onSubmit={submit} noValidate>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="binding-app">앱</FieldLabel>
              <Select value={subject} onValueChange={setSubject}>
                <SelectTrigger id="binding-app" className="w-full">
                  <SelectValue placeholder="앱 선택" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {(apps.data ?? []).map((app) => (
                      <SelectItem key={app.slug} value={`app:${app.slug}`}>
                        {app.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="binding-rule">검토 규칙</FieldLabel>
              <Select value={ruleId} onValueChange={setRuleId}>
                <SelectTrigger id="binding-rule" className="w-full">
                  <SelectValue placeholder="규칙 선택" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {rules.map((rule) => (
                      <SelectItem key={rule.id} value={rule.id}>
                        {rule.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel htmlFor="binding-hours">최대 사용 기간</FieldLabel>
              <div className="flex items-center gap-2">
                <Input id="binding-hours" type="number" inputMode="numeric" className="w-28" min={1} max={720} value={maxHours} onChange={(event) => setMaxHours(event.target.value)} />
                <span className="text-sm text-ink-2">시간</span>
              </div>
              {failure ? <FieldError>{failure}</FieldError> : null}
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>
            취소
          </Button>
          <Button type="submit" form="create-binding" disabled={create.isPending || !subject || !ruleId}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            연결
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function RequestsSection() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useAdminRequests()

  const revoke = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/access-requests/${id}/revoke`, { method: 'POST', body: '{}' }),
    onSuccess: async () => {
      toast.success('허용을 회수했어요.')
      await queryClient.invalidateQueries({ queryKey: requestsKey })
    },
    onError: () => toast.error('회수하지 못했어요.'),
  })

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">전체 요청</h2>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>요청 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : data!.length === 0 ? (
        <p className="py-8 text-center text-sm text-ink-2">아직 요청이 없어요.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={data!.filter((request) => request.status === 'approved').map((request) => request.id)} label="회수할 수 있는 요청 모두 선택" />
              <TableHead>앱</TableHead>
              <TableHead>사유</TableHead>
              <TableHead>상태</TableHead>
              <TableHead>요청일</TableHead>
              <TableHead className="w-20" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {data!.map((request) => {
              const cells = (
                <>
                  <TableCell className="font-medium">{subjectLabel(request.subject, null)}</TableCell>
                  <TableCell className="max-w-xs truncate text-ink-2">{request.justification}</TableCell>
                  <TableCell>
                    <Badge variant={request.status === 'approved' ? 'success' : request.status === 'pending' ? 'info' : 'secondary'}>{STATUS_LABELS[request.status]}</Badge>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-ink-2 tabular-nums">{formatDateTime(request.createdAt)}</TableCell>
                  <TableCell>
                    {request.status === 'approved' ? (
                      <ConfirmAction
                        title="승인한 접근을 회수할까요?"
                        description="이 사용자는 바로 해당 앱 접근을 잃어요. 이미 앱에서 열어 둔 세션은 앱이 확인할 때까지 남을 수 있어요."
                        confirmLabel="회수"
                        onConfirm={() => revoke.mutate(request.id)}
                      >
                        <Button variant="destructive-ghost" size="sm" disabled={revoke.isPending}>
                          회수
                        </Button>
                      </ConfirmAction>
                    ) : null}
                  </TableCell>
                </>
              )
              // Only an approved request can be revoked, so only those rows are picked.
              return request.status === 'approved' ? (
                <PickRow key={request.id} id={request.id} label={`${subjectLabel(request.subject, null)} 요청`}>
                  {cells}
                </PickRow>
              ) : (
                <TableRow key={request.id}>
                  <TableCell className="w-10 pr-0" />
                  {cells}
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      )}
    </section>
  )
}
