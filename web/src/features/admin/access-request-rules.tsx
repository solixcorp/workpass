import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmAction, ConfirmDialog } from '@/components/confirm-dialog'
import { PickAllHead, PickItem, PickRow } from '@/components/pick'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { PickedPerson } from '@/features/audit/person-picker'
import { DeleteButton, ListState, SectionHeading } from '@/features/integrations/hub-parts'
import { apiFetch } from '@/lib/api'
import { formatDuration, subjectLabel } from '@/lib/access-requests'
import { nameProblem, refusalText } from '@/lib/governance'
import {
  appRowsQuery,
  bindingsKey,
  namesOf,
  removeBinding,
  removeRule,
  rulesKey,
  useBindings,
  useGroupNames,
  usePeople,
  useRules,
  useSubjectNames,
  type Binding,
  type Rule,
} from './governance-data'
import { GroupChecklist, PeopleField } from './people'

export function RulesSection() {
  const queryClient = useQueryClient()
  const query = useRules()
  const bindings = useBindings()
  const groups = useGroupNames()
  const person = usePeople((query.data ?? []).flatMap((rule) => rule.reviewerUsers))
  const [createOpen, setCreateOpen] = useState(false)
  const [doomed, setDoomed] = useState<Rule | null>(null)

  const remove = useMutation({
    mutationFn: removeRule,
    onSuccess: () => toast.success('규칙을 삭제했어요.'),
    onError: (cause: unknown) => toast.error(refusalText(cause, '규칙을 삭제하지 못했어요.')),
    onSettled: async () => {
      setDoomed(null)
      await queryClient.invalidateQueries({ queryKey: rulesKey })
    },
  })

  const bound = new Set(bindings.data?.map((binding) => binding.ruleId))
  const reviewers = (rule: Rule) =>
    namesOf([...rule.reviewerUsers.map((id) => person(id).name), ...rule.reviewerGroups.map((id) => `${groups.get(id) ?? '삭제된'} 그룹`)])
  const add = (
    <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
      <PlusIcon data-icon="inline-start" />
      규칙 추가
    </Button>
  )

  return (
    <section className="flex flex-col gap-3">
      <SectionHeading title="검토 규칙" description="누가, 몇 명이 승인하면 접근이 열리는지 정해요. 한 번의 검토로 끝나는 요청에 써요." action={query.data?.length ? add : undefined} />
      <ListState
        query={query}
        failed="규칙을 불러오지 못했어요."
        empty={query.data?.length === 0}
        emptyTitle="검토 규칙이 없어요"
        emptyDescription="규칙을 만들고 앱에 연결하면 사용자가 그 앱의 접근을 요청할 수 있어요."
        emptyAction={add}
      >
        <ItemGroup className="gap-2" data-pick-scope="rules">
          {query.data?.map((rule) => (
            <PickItem key={rule.id} id={rule.id} label={rule.name} variant="outline">
              <ItemContent className="min-w-0">
                <ItemTitle>{rule.name}</ItemTitle>
                <ItemDescription>
                  {rule.minReviewersPerGroup ? `그룹마다 ${rule.minReviewers}명이 승인해야 해요` : `${rule.minReviewers}명이 승인하면 열려요`} · {reviewers(rule)}
                </ItemDescription>
              </ItemContent>
              <ItemActions>
                <DeleteButton
                  label={`${rule.name} 삭제`}
                  blocked={bound.has(rule.id) ? '앱에 연결돼 있어요. 먼저 연결을 해제해야 삭제할 수 있어요.' : null}
                  disabled={remove.isPending}
                  onClick={() => setDoomed(rule)}
                />
              </ItemActions>
            </PickItem>
          ))}
        </ItemGroup>
      </ListState>
      <CreateRuleDialog open={createOpen} onClose={() => setCreateOpen(false)} />
      <ConfirmDialog
        open={doomed !== null}
        title="이 규칙을 삭제할까요?"
        description="삭제한 규칙은 되돌릴 수 없어요."
        details={doomed ? [{ label: '규칙', value: doomed.name }, { label: '검토자', value: reviewers(doomed) }] : undefined}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => doomed && remove.mutate(doomed.id)}
        onCancel={() => setDoomed(null)}
      />
    </section>
  )
}

function CreateRuleDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="sm:max-w-lg">{open ? <CreateRuleForm onClose={onClose} /> : null}</DialogContent>
    </Dialog>
  )
}

function CreateRuleForm({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [min, setMin] = useState('1')
  const [perGroup, setPerGroup] = useState(false)
  const [users, setUsers] = useState<PickedPerson[]>([])
  const [groups, setGroups] = useState<string[]>([])
  const [failure, setFailure] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      apiFetch('/api/admin/access-request-rules', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          minReviewers: Number(min),
          minReviewersPerGroup: perGroup,
          reviewerUsers: users.map((user) => user.id),
          reviewerGroups: groups,
        }),
      }),
    onSuccess: async () => {
      toast.success('규칙을 만들었어요.')
      onClose()
      await queryClient.invalidateQueries({ queryKey: rulesKey })
    },
    onError: (cause: unknown) => setFailure(refusalText(cause, '규칙을 만들지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    const wrongName = nameProblem(name)
    if (wrongName) {
      setFailure(wrongName)
    } else if (perGroup && groups.length === 0) {
      setFailure('그룹마다 승인을 받으려면 검토 그룹을 하나 이상 고르세요.')
    } else if (users.length + groups.length === 0) {
      setFailure('검토자나 검토 그룹을 하나 이상 고르세요.')
    } else if (!groups.length && Number(min) > users.length) {
      setFailure(`검토자는 ${users.length}명인데 ${min}명의 승인이 필요해요.`)
    } else {
      create.mutate()
    }
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>검토 규칙 추가</DialogTitle>
        <DialogDescription>요청한 사람은 자기 요청을 검토할 수 없어요. 규칙은 만든 뒤에 고칠 수 없으니, 바꾸려면 새로 만들어 연결하세요.</DialogDescription>
      </DialogHeader>
      <form id="create-rule" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="rule-name">이름</FieldLabel>
            <Input id="rule-name" autoComplete="off" spellCheck={false} maxLength={64} value={name} onChange={(event) => setName(event.target.value)} />
            <FieldDescription>영문, 숫자, 점, 밑줄, 하이픈. 예: it-approvers</FieldDescription>
          </Field>
          <PeopleField label="검토자" value={users} onChange={setUsers} />
          <GroupChecklist legend="검토 그룹" description="고른 그룹의 멤버라면 누구나 검토할 수 있어요." value={groups} onChange={setGroups} />
          <Field orientation="horizontal">
            <div className="flex min-w-0 flex-1 flex-col gap-1">
              <FieldLabel htmlFor="rule-per-group">그룹마다 승인 받기</FieldLabel>
              <FieldDescription>
                켜면 고른 그룹마다 정한 인원이 승인해야 해요. 따로 고른 검토자의 승인만으로는 열리지 않고, 여러 그룹에 속한 사람의 승인은 그룹마다 반영돼요.
              </FieldDescription>
            </div>
            <Switch id="rule-per-group" checked={perGroup} onCheckedChange={setPerGroup} />
          </Field>
          <Field>
            <FieldLabel htmlFor="rule-min">{perGroup ? '그룹마다 필요한 승인 수' : '필요한 승인 수'}</FieldLabel>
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
          {failure ? <FieldError>{failure}</FieldError> : null}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>
          취소
        </Button>
        <Button type="submit" form="create-rule" disabled={create.isPending || !name.trim()}>
          {create.isPending ? <Spinner data-icon="inline-start" /> : null}
          추가
        </Button>
      </DialogFooter>
    </>
  )
}

export function BindingsSection() {
  const queryClient = useQueryClient()
  const rules = useRules()
  const query = useBindings()
  const nameOf = useSubjectNames()
  const groups = useGroupNames()
  const person = usePeople((query.data ?? []).flatMap((binding) => binding.requesterUsers))
  const [createOpen, setCreateOpen] = useState(false)

  const remove = useMutation({
    mutationFn: removeBinding,
    onSuccess: () => toast.success('연결을 해제했어요.'),
    // The requests of the app went with it.
    onSettled: () => Promise.all([queryClient.invalidateQueries({ queryKey: bindingsKey }), queryClient.invalidateQueries({ queryKey: ['admin', 'access-requests'] })]),
    onError: (cause: unknown) => toast.error(refusalText(cause, '해제하지 못했어요.')),
  })

  const ruleName = (id: string) => rules.data?.find((rule) => rule.id === id)?.name ?? '—'
  const appName = (subject: string) => nameOf(subject) ?? subjectLabel(subject, null)
  const requesters = (binding: Binding) =>
    namesOf([...binding.requesterUsers.map((id) => person(id).name), ...binding.requesterGroups.map((id) => `${groups.get(id) ?? '삭제된'} 그룹`)]) || '모든 사용자'
  // Without a rule there is nothing to connect: the rules above say what to do first.
  const add = rules.data?.length ? (
    <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
      <PlusIcon data-icon="inline-start" />앱 연결
    </Button>
  ) : undefined

  return (
    <section className="flex flex-col gap-3">
      <SectionHeading title="요청을 받는 앱" description="규칙을 앱에 연결하면 사용자의 접근 요청 화면에 그 앱이 나타나요." action={query.data?.length ? add : undefined} />
      <ListState
        query={query}
        failed="연결된 앱을 불러오지 못했어요."
        empty={query.data?.length === 0}
        emptyTitle="연결된 앱이 없어요"
        emptyDescription={rules.data?.length ? '앱을 연결하면 사용자가 그 앱의 접근을 요청할 수 있어요.' : '먼저 위에서 검토 규칙을 만드세요.'}
        emptyAction={add}
      >
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={query.data?.map((binding) => binding.id) ?? []} label="연결된 앱 모두 선택" />
              <TableHead>앱</TableHead>
              <TableHead>규칙</TableHead>
              <TableHead>요청할 수 있는 사람</TableHead>
              <TableHead>최대 사용 기간</TableHead>
              <TableHead>검토 기한</TableHead>
              <TableHead className="w-12" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {query.data?.map((binding) => (
              <PickRow key={binding.id} id={binding.id} label={appName(binding.subject)}>
                <TableCell className="font-medium">{appName(binding.subject)}</TableCell>
                <TableCell>{ruleName(binding.ruleId)}</TableCell>
                <TableCell className="text-ink-2">{requesters(binding)}</TableCell>
                <TableCell className="tabular-nums">{formatDuration(binding.maxGrantedExpirySeconds)}</TableCell>
                <TableCell className="tabular-nums">{formatDuration(binding.pendingExpirySeconds)}</TableCell>
                <TableCell>
                  <ConfirmAction
                    title="이 연결을 해제할까요?"
                    description="이 앱이 받은 요청 기록이 모두 지워지고, 승인받아 쓰던 사람도 바로 앱을 열 수 없게 돼요. 되돌릴 수 없어요."
                    details={[
                      { label: '앱', value: appName(binding.subject) },
                      { label: '규칙', value: ruleName(binding.ruleId) },
                    ]}
                    confirmLabel="해제"
                    onConfirm={() => remove.mutate(binding.id)}
                  >
                    <Button variant="destructive-ghost" size="icon-sm" aria-label={`${appName(binding.subject)} 연결 해제`} disabled={remove.isPending}>
                      <Trash2Icon />
                    </Button>
                  </ConfirmAction>
                </TableCell>
              </PickRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          {createOpen ? <CreateBindingForm rules={rules.data ?? []} taken={query.data?.map((binding) => binding.subject) ?? []} onClose={() => setCreateOpen(false)} /> : null}
        </DialogContent>
      </Dialog>
    </section>
  )
}

function CreateBindingForm({ rules, taken, onClose }: { rules: Rule[]; taken: string[]; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [subject, setSubject] = useState('')
  const [ruleId, setRuleId] = useState(rules.length === 1 ? rules[0]!.id : '')
  const [maxHours, setMaxHours] = useState('24')
  const [requesters, setRequesters] = useState<string[]>([])
  const [failure, setFailure] = useState<string | null>(null)

  const apps = useQuery(appRowsQuery)
  const free = (apps.data ?? []).filter((app) => !taken.includes(`app:${app.slug}`))
  const signsIn = free.some((app) => `app:${app.slug}` === subject && app.binding && app.protocol !== 'bookmark')

  const create = useMutation({
    mutationFn: () =>
      apiFetch('/api/admin/access-request-bindings', {
        method: 'POST',
        body: JSON.stringify({ subject, ruleId, maxGrantedExpirySeconds: Number(maxHours) * 3600, requesterGroups: requesters }),
      }),
    onSuccess: async () => {
      toast.success('앱을 연결했어요.')
      onClose()
      await queryClient.invalidateQueries({ queryKey: bindingsKey })
    },
    onError: (cause: unknown) => setFailure(refusalText(cause, '연결하지 못했어요.')),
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
    <>
      <DialogHeader>
        <DialogTitle>요청을 받을 앱 연결</DialogTitle>
        <DialogDescription>승인되면 앱을 쓸 수 있는 그룹에 속하지 않아도, 정한 기간 동안 앱을 열 수 있어요.</DialogDescription>
      </DialogHeader>
      <form id="create-binding" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="binding-app">앱</FieldLabel>
            <Select value={subject} onValueChange={setSubject}>
              <SelectTrigger id="binding-app" className="w-full">
                <SelectValue placeholder={apps.isPending ? '불러오는 중…' : free.length ? '앱 선택' : '연결할 앱이 없어요'} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {free.map((app) => (
                    <SelectItem key={app.slug} value={`app:${app.slug}`}>
                      {app.name}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {apps.error ? <FieldError>앱 목록을 불러오지 못했어요.</FieldError> : null}
            {signsIn ? (
              <FieldDescription>
                WorkPass로 로그인하는 앱이에요. 그룹으로 제한된 앱이라면 승인돼도 앱의 로그인이 거절돼요. 결재선에서 앱을 여는 그룹을 대상으로 고르면 로그인까지 열려요.
              </FieldDescription>
            ) : null}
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
          <Field>
            <FieldLabel htmlFor="binding-hours">최대 사용 기간</FieldLabel>
            <div className="flex items-center gap-2">
              <Input id="binding-hours" type="number" inputMode="numeric" className="w-28" min={1} max={720} value={maxHours} onChange={(event) => setMaxHours(event.target.value)} />
              <span className="text-sm text-ink-2">시간</span>
            </div>
            <FieldDescription>요청하는 사람은 이 기간 안에서 필요한 만큼 고를 수 있어요.</FieldDescription>
          </Field>
          <GroupChecklist legend="요청할 수 있는 그룹 (선택)" description="고르지 않으면 모든 사용자가 요청할 수 있어요." value={requesters} onChange={setRequesters} />
          {failure ? <FieldError>{failure}</FieldError> : null}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>
          취소
        </Button>
        <Button type="submit" form="create-binding" disabled={create.isPending || !subject || !ruleId}>
          {create.isPending ? <Spinner data-icon="inline-start" /> : null}
          연결
        </Button>
      </DialogFooter>
    </>
  )
}
