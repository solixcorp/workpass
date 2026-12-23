import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowDownIcon, ArrowUpIcon, PlusIcon } from 'lucide-react'
import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

const HOOK_TYPES = {
  'token.pre_issue': '토큰 발급 전',
  'saml.pre_issue': 'SAML 응답 발급 전',
  'registration.pre_create': '사용자 등록 전',
} as const
const FAIL_MODES = { fail_closed: '요청 차단', fail_open: '요청 계속' } as const
const OUTCOMES = { any: '모든 결과', success: '성공', failure: '실패', denied: '거부' } as const
const STEP_LABELS = {
  add_to_group: '그룹에 추가',
  remove_from_group: '그룹에서 제거',
  set_user_attribute: '사용자 속성 설정',
  revoke_user_sessions: '사용자 세션 해제',
  send_webhook: '웹훅 보내기',
} as const
const RUN_STATUSES = { succeeded: '성공', failed: '실패', skipped: '건너뜀', denied: '거부' } as const
const STEP_REASONS: Record<string, string> = {
  administrator_protected: '관리자 세션을 보호했어요.',
  no_target_user: '이 이벤트에 대상 사용자가 없어요.',
  target_user_not_found: '대상 사용자를 찾지 못했어요.',
  group_not_found: '그룹을 찾지 못했어요.',
  attribute_limits_exceeded: '속성 이름, 값 또는 개수 제한을 확인해 주세요.',
  concurrent_attribute_update: '다른 요청이 동시에 속성을 수정했어요.',
  signing_key_unavailable: '웹훅 서명 키를 준비하지 못했어요.',
  run_incomplete: '실행 결과를 기록하지 못했어요.',
  invalid_workflow_steps: '저장된 단계를 읽지 못했어요.',
  step_failed: '이 단계를 실행하지 못했어요.',
}

type HookType = keyof typeof HOOK_TYPES
type FailMode = keyof typeof FAIL_MODES
type RunStatus = keyof typeof RUN_STATUSES
type Outcome = keyof typeof OUTCOMES
type StepKind = keyof typeof STEP_LABELS
type ValueType = 'string' | 'number' | 'boolean'
type Step =
  | { kind: 'add_to_group' | 'remove_from_group'; groupId: string }
  | { kind: 'set_user_attribute'; key: string; value: string | number | boolean }
  | { kind: 'revoke_user_sessions' }
  | { kind: 'send_webhook'; url: string }
type InlineHook = {
  slug: string; name: string; hook_type: HookType; endpoint_url: string; timeout_ms: number
  fail_mode: FailMode; enabled: number; last_invoked_at: string | null; last_status: RunStatus | null
}
type Workflow = {
  id: string; name: string; trigger_event_type: string; condition_outcome: Exclude<Outcome, 'any'> | null
  enabled: number; steps: Step[]; last_run_at: string | null
}
type Run = {
  id: string; status: RunStatus; trigger_event_id: string; created_at: string
  step_results: { index?: number; kind?: StepKind; status: RunStatus; reason?: string }[]
}
type HookResult = { status: RunStatus; allowed: boolean; denyReason?: string; addedClaims: Record<string, unknown>; addedSamlAttributes: { name: string; value: string }[] }
type ItemRef = { resource: 'inline-hooks' | 'workflows'; id: string; name: string }
type Editor = { kind: 'hook'; hook?: InlineHook } | { kind: 'workflow'; workflow?: Workflow }

const queryKey = ['admin', 'integrations', 'hooks-workflows'] as const
const resourcePath = (resource: ItemRef['resource'], id?: string) => `/api/admin/${resource}${id ? `/${encodeURIComponent(id)}` : ''}`

export function HooksWorkflowsTab() {
  const client = useQueryClient()
  const [editor, setEditor] = useState<Editor | null>(null)
  const [removing, setRemoving] = useState<ItemRef | null>(null)
  const [trigger, setTrigger] = useState<Workflow | null>(null)
  const [history, setHistory] = useState<Workflow | null>(null)
  const [sample, setSample] = useState<{ hook: InlineHook; result: HookResult } | null>(null)
  const hooks = useQuery({ queryKey: [...queryKey, 'inline-hooks'], queryFn: () => apiFetch<{ hooks: InlineHook[] }>(resourcePath('inline-hooks')) })
  const workflows = useQuery({ queryKey: [...queryKey, 'workflows'], queryFn: () => apiFetch<{ workflows: Workflow[] }>(resourcePath('workflows')) })
  const refresh = () => client.invalidateQueries({ queryKey })

  const change = useMutation({
    mutationFn: ({ item, action }: { item: ItemRef; action: 'enable' | 'disable' | 'delete' }) => apiFetch(
      `${resourcePath(item.resource, item.id)}${action === 'delete' ? '' : `/${action}`}`,
      { method: action === 'delete' ? 'DELETE' : 'POST' },
    ),
    onSuccess: async (_, { action }) => {
      if (action === 'delete') {
        setRemoving(null)
        toast.success('삭제했어요.')
      }
      await refresh()
    },
    onError: () => toast.error('변경하지 못했어요. 상태를 새로 확인해 주세요.'),
  })
  const testHook = useMutation({
    mutationFn: (hook: InlineHook) => apiFetch<HookResult>(`${resourcePath('inline-hooks', hook.slug)}/test`, { method: 'POST' }),
    onSuccess: async (result, hook) => { setSample({ hook, result }); await refresh() },
    onError: () => toast.error('훅을 테스트하지 못했어요.'),
  })

  return (
    <div className="flex flex-col gap-8">
      <Section title="동기식 인라인 훅" description="토큰 발급이나 사용자 등록에 앞서 외부 서비스에 결정을 요청해요."
        addLabel="훅 추가" onAdd={() => setEditor({ kind: 'hook' })}>
        {hooks.isPending && <Skeleton className="h-28 w-full rounded-md" />}
        {hooks.isError && <Failure>인라인 훅을 불러오지 못했어요.</Failure>}
        {hooks.data?.hooks.length === 0 && <p className="text-sm text-muted-foreground">등록된 인라인 훅이 없어요.</p>}
        {hooks.data?.hooks.map((hook) => {
          const item: ItemRef = { resource: 'inline-hooks', id: hook.slug, name: hook.name }
          return (
            <ResourceCard key={hook.slug} name={hook.name} description={`${HOOK_TYPES[hook.hook_type]} · ${hook.slug}`}
              enabled={Boolean(hook.enabled)} pending={change.isPending} onToggle={(enabled) => change.mutate({ item, action: enabled ? 'enable' : 'disable' })}
              onEdit={() => setEditor({ kind: 'hook', hook })} onRemove={() => setRemoving(item)}
              actions={<Button variant="outline" size="sm" disabled={testHook.isPending} onClick={() => testHook.mutate(hook)}>테스트</Button>}>
              <p className="break-all text-muted-foreground">{hook.endpoint_url}</p>
              <p className="flex flex-wrap items-center gap-2">{hook.timeout_ms}ms · 실패 시 {FAIL_MODES[hook.fail_mode]}
                {hook.last_status && <StatusBadge status={hook.last_status} />}
                {hook.last_invoked_at && <span className="text-muted-foreground">최근 호출 {formatDateTime(hook.last_invoked_at)}</span>}
              </p>
            </ResourceCard>
          )
        })}
      </Section>

      <Section title="노코드 자동화 워크플로" description="이벤트와 결과를 조건으로 정하고, 실행할 작업을 순서대로 구성해요."
        addLabel="워크플로 추가" onAdd={() => setEditor({ kind: 'workflow' })}>
        {workflows.isPending && <Skeleton className="h-28 w-full rounded-md" />}
        {workflows.isError && <Failure>워크플로를 불러오지 못했어요.</Failure>}
        {workflows.data?.workflows.length === 0 && <p className="text-sm text-muted-foreground">등록된 워크플로가 없어요.</p>}
        {workflows.data?.workflows.map((workflow) => {
          const item: ItemRef = { resource: 'workflows', id: workflow.id, name: workflow.name }
          return (
            <ResourceCard key={workflow.id} name={workflow.name} description={`${workflow.trigger_event_type} · ${OUTCOMES[workflow.condition_outcome ?? 'any']}`}
              enabled={Boolean(workflow.enabled)} pending={change.isPending} onToggle={(enabled) => change.mutate({ item, action: enabled ? 'enable' : 'disable' })}
              onEdit={() => setEditor({ kind: 'workflow', workflow })} onRemove={() => setRemoving(item)}
              actions={<>
                <Button variant="outline" size="sm" onClick={() => setTrigger(workflow)}>테스트 실행</Button>
                <Button variant="outline" size="sm" onClick={() => setHistory(workflow)}>실행 기록</Button>
              </>}>
              <ol className="flex flex-wrap gap-2">
                {workflow.steps.map((step, index) => <li key={index}><Badge variant="secondary">{index + 1}. {STEP_LABELS[step.kind]}</Badge></li>)}
              </ol>
              {workflow.last_run_at && <p className="text-muted-foreground">최근 실행 {formatDateTime(workflow.last_run_at)}</p>}
            </ResourceCard>
          )
        })}
      </Section>

      {editor?.kind === 'hook' && <HookEditor hook={editor.hook} onClose={() => setEditor(null)} onSaved={refresh} />}
      {editor?.kind === 'workflow' && <WorkflowEditor workflow={editor.workflow} onClose={() => setEditor(null)} onSaved={refresh} />}
      {trigger && <TriggerDialog workflow={trigger} onClose={() => setTrigger(null)} onRun={async () => {
        setTrigger(null)
        setHistory(trigger)
        await refresh()
      }} />}
      {history && <HistoryDialog workflow={history} onClose={() => setHistory(null)} />}
      {sample && <Dialog open onOpenChange={(open) => !open && setSample(null)}>
        <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-lg">
          <DialogHeader><DialogTitle>{sample.hook.name} 테스트 결과</DialogTitle>
            <DialogDescription>예시 데이터를 보내 받은 응답이에요.</DialogDescription></DialogHeader>
          <div className="flex flex-wrap gap-2"><StatusBadge status={sample.result.status} />
            <Badge variant="outline">{sample.result.allowed ? '요청 허용' : '요청 거부'}</Badge></div>
          {sample.result.denyReason && <p className="break-words text-sm">{sample.result.denyReason}</p>}
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify({
            addedClaims: sample.result.addedClaims, addedSamlAttributes: sample.result.addedSamlAttributes,
          }, null, 2)}</pre>
        </DialogContent>
      </Dialog>}
      <ConfirmDialog open={removing !== null} title={`${removing?.name ?? ''} 설정을 삭제할까요?`}
        description={removing?.resource === 'workflows' ? '워크플로와 실행 기록을 함께 삭제해요.' : '인라인 훅과 저장된 서명 비밀을 삭제해요.'}
        confirmLabel="삭제" pending={change.isPending} onCancel={() => setRemoving(null)}
        onConfirm={() => removing && change.mutate({ item: removing, action: 'delete' })} />
    </div>
  )
}

function Section({ title, description, addLabel, onAdd, children }: {
  title: string; description: string; addLabel: string; onAdd: () => void; children: ReactNode
}) {
  return <section className="flex flex-col gap-3">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="flex flex-col gap-1"><h2 className="text-base font-semibold">{title}</h2>
        <p className="text-sm text-muted-foreground">{description}</p></div>
      <Button variant="outline" size="sm" onClick={onAdd}><PlusIcon data-icon="inline-start" />{addLabel}</Button>
    </div>
    {children}
  </section>
}

function ResourceCard({ name, description, enabled, pending, onToggle, onEdit, onRemove, actions, children }: {
  name: string; description: string; enabled: boolean; pending: boolean; onToggle: (on: boolean) => void
  onEdit: () => void; onRemove: () => void; actions: ReactNode; children: ReactNode
}) {
  return <Card size="sm">
    <CardHeader>
      <CardTitle className="break-words">{name}</CardTitle>
      <CardDescription className="break-all">{description}</CardDescription>
      <CardAction className="flex items-center gap-2">
        <Badge variant={enabled ? 'success' : 'secondary'}>{enabled ? '사용 중' : '꺼짐'}</Badge>
        <Switch aria-label={`${name} 활성화`} checked={enabled} disabled={pending} onCheckedChange={onToggle} />
      </CardAction>
    </CardHeader>
    <CardContent className="flex flex-col gap-2">{children}</CardContent>
    <CardFooter className="gap-2">
      <Button variant="outline" size="sm" onClick={onEdit}>수정</Button>{actions}
      {!enabled && <Button variant="destructive-ghost" size="sm" disabled={pending} onClick={onRemove}>삭제</Button>}
    </CardFooter>
  </Card>
}

function Failure({ children }: { children: ReactNode }) {
  return <Alert variant="destructive"><AlertDescription>{children}</AlertDescription></Alert>
}

function StatusBadge({ status }: { status: RunStatus }) {
  return <Badge variant={status === 'succeeded' ? 'success' : status === 'skipped' ? 'secondary' : 'destructive'}>{RUN_STATUSES[status]}</Badge>
}

function Choice<T extends string>({ id, value, options, onChange }: {
  id: string; value: T; options: Record<T, string>; onChange: (value: T) => void
}) {
  return <Select value={value} onValueChange={(next) => onChange(next as T)}>
    <SelectTrigger id={id} className="w-full"><SelectValue /></SelectTrigger>
    <SelectContent position="popper"><SelectGroup>
      {Object.entries(options).map(([key, label]) => <SelectItem key={key} value={key}>{String(label)}</SelectItem>)}
    </SelectGroup></SelectContent>
  </Select>
}

function SaveDialog({ title, description, pending, onClose, onSubmit, children }: {
  title: string; description: string; pending: boolean; onClose: () => void
  onSubmit: (event: FormEvent<HTMLFormElement>) => void; children: ReactNode
}) {
  return <Dialog open onOpenChange={(open) => !open && !pending && onClose()}>
    <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-xl">
      <DialogHeader><DialogTitle>{title}</DialogTitle><DialogDescription>{description}</DialogDescription></DialogHeader>
      <form className="flex flex-col gap-5" onSubmit={onSubmit}>
        <FieldGroup>{children}</FieldGroup>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={pending} onClick={onClose}>취소</Button>
          <Button type="submit" disabled={pending}>{pending ? '저장 중' : '저장'}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
}

function HookEditor({ hook, onClose, onSaved }: { hook?: InlineHook; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [hookType, setHookType] = useState<HookType>(hook?.hook_type ?? 'token.pre_issue')
  const [failMode, setFailMode] = useState<FailMode>(hook?.fail_mode ?? 'fail_closed')
  const save = useMutation({
    mutationFn: (form: FormData) => apiFetch(resourcePath('inline-hooks', hook?.slug), {
      method: hook ? 'PUT' : 'POST',
      body: JSON.stringify({ slug: form.get('slug'), name: form.get('name'), hookType, failMode,
        endpointUrl: form.get('endpoint'), timeoutMs: Number(form.get('timeout')), secret: form.get('secret') || undefined }),
    }),
    onSuccess: async () => { toast.success('인라인 훅을 저장했어요.'); await onSaved(); onClose() },
  })
  return <SaveDialog title={hook ? '인라인 훅 수정' : '인라인 훅 추가'} description="훅을 호출할 시점과 HTTPS 주소를 정해요."
    pending={save.isPending} onClose={onClose} onSubmit={(event) => { event.preventDefault(); save.mutate(new FormData(event.currentTarget)) }}>
    <Field><FieldLabel htmlFor="hook-name">이름</FieldLabel><Input name="name" id="hook-name" defaultValue={hook?.name} maxLength={128} required /></Field>
    <Field><FieldLabel htmlFor="hook-slug">식별자</FieldLabel><Input name="slug" id="hook-slug" defaultValue={hook?.slug}
      readOnly={Boolean(hook)} pattern="[a-z0-9]+(?:\x2d[a-z0-9]+)*" maxLength={64} required />
      {!hook && <FieldDescription>영문 소문자, 숫자, 하이픈을 쓸 수 있어요.</FieldDescription>}</Field>
    <Field><FieldLabel htmlFor="hook-type">호출 시점</FieldLabel><Choice id="hook-type" value={hookType} options={HOOK_TYPES} onChange={setHookType} /></Field>
    <Field><FieldLabel htmlFor="hook-endpoint">HTTPS 주소</FieldLabel><Input name="endpoint" id="hook-endpoint" type="url" defaultValue={hook?.endpoint_url} maxLength={2048} required /></Field>
    <Field><FieldLabel htmlFor="hook-secret">서명 비밀</FieldLabel><Input name="secret" id="hook-secret" type="password" autoComplete="new-password" maxLength={1024} required={!hook} />
      {hook && <FieldDescription>비워 두면 기존 값을 사용해요.</FieldDescription>}</Field>
    <Field><FieldLabel htmlFor="hook-timeout">제한 시간 (ms)</FieldLabel><Input name="timeout" id="hook-timeout" type="number" min={500} max={5000} defaultValue={hook?.timeout_ms ?? 2500} required /></Field>
    <Field><FieldLabel htmlFor="hook-failure">호출 실패 시</FieldLabel><Choice id="hook-failure" value={failMode} options={FAIL_MODES} onChange={setFailMode} /></Field>
    {save.isError && <Failure>저장하지 못했어요. 식별자, HTTPS 주소와 입력값을 확인해 주세요.</Failure>}
  </SaveDialog>
}

type StepDraft = { id: string; kind: StepKind; groupId: string; key: string; valueType: ValueType; value: string; url: string }

function stepDraft(step?: Step): StepDraft {
  const value = step?.kind === 'set_user_attribute' ? step.value : ''
  const valueType: ValueType = typeof value === 'boolean' ? 'boolean' : typeof value === 'number' ? 'number' : 'string'
  return { id: crypto.randomUUID(), kind: step?.kind ?? 'add_to_group', groupId: step && 'groupId' in step ? step.groupId : '',
    key: step?.kind === 'set_user_attribute' ? step.key : '', valueType, value: String(value), url: step?.kind === 'send_webhook' ? step.url : '' }
}

function toStep(step: StepDraft): Step {
  switch (step.kind) {
    case 'add_to_group':
    case 'remove_from_group': return { kind: step.kind, groupId: step.groupId.trim() }
    case 'set_user_attribute': return { kind: step.kind, key: step.key.trim(), value: step.valueType === 'number' ? Number(step.value)
      : step.valueType === 'boolean' ? step.value === 'true' : step.value }
    case 'send_webhook': return { kind: step.kind, url: step.url.trim() }
    case 'revoke_user_sessions': return { kind: step.kind }
  }
}

function WorkflowEditor({ workflow, onClose, onSaved }: { workflow?: Workflow; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [outcome, setOutcome] = useState<Outcome>(workflow?.condition_outcome ?? 'any')
  const [steps, setSteps] = useState<StepDraft[]>(() => workflow ? workflow.steps.map(stepDraft) : [stepDraft()])
  const groupSteps = steps.some((step) => step.kind === 'add_to_group' || step.kind === 'remove_from_group')
  const groups = useQuery({ queryKey: [...queryKey, 'groups'], enabled: groupSteps, queryFn: () =>
    apiFetch<{ groups: { id: string; name: string }[] }>('/api/admin/directory-groups?limit=100') })
  const save = useMutation({
    mutationFn: (form: FormData) => apiFetch(resourcePath('workflows', workflow?.id), {
      method: workflow ? 'PUT' : 'POST', body: JSON.stringify({ name: form.get('name'), triggerEventType: form.get('trigger'),
        conditionOutcome: outcome === 'any' ? null : outcome, steps: steps.map(toStep) }),
    }),
    onSuccess: async () => { toast.success('워크플로를 저장했어요.'); await onSaved(); onClose() },
  })
  const update = (id: string, fields: Partial<StepDraft>) => setSteps((prev) => prev.map((step) => step.id === id ? { ...step, ...fields } : step))
  const move = (index: number, offset: number) => setSteps((prev) => {
    const next = [...prev]
    const [moving] = next.splice(index, 1)
    next.splice(index + offset, 0, moving)
    return next
  })
  return <SaveDialog title={workflow ? '워크플로 수정' : '워크플로 추가'} description="이벤트가 발생하면 위에서부터 순서대로 실행해요."
    pending={save.isPending} onClose={onClose} onSubmit={(event) => { event.preventDefault(); save.mutate(new FormData(event.currentTarget)) }}>
    <Field><FieldLabel htmlFor="workflow-name">이름</FieldLabel><Input name="name" id="workflow-name" maxLength={128} defaultValue={workflow?.name} required /></Field>
    <Field><FieldLabel htmlFor="workflow-trigger">트리거 이벤트</FieldLabel><Input name="trigger" id="workflow-trigger"
      placeholder="registration.self_service.created" maxLength={128} defaultValue={workflow?.trigger_event_type} required /></Field>
    <Field><FieldLabel htmlFor="workflow-outcome">이벤트 결과</FieldLabel><Choice id="workflow-outcome" value={outcome} options={OUTCOMES} onChange={setOutcome} /></Field>
    <ol className="flex flex-col gap-3" aria-label="워크플로 단계">
      {steps.map((step, index) => <li key={step.id}>
        <Card size="sm">
          <CardHeader><CardTitle>{index + 1}단계</CardTitle><CardAction className="flex gap-1">
            <Button type="button" variant="ghost" size="icon-sm" aria-label="단계를 위로 이동" disabled={index === 0} onClick={() => move(index, -1)}><ArrowUpIcon /></Button>
            <Button type="button" variant="ghost" size="icon-sm" aria-label="단계를 아래로 이동" disabled={index === steps.length - 1} onClick={() => move(index, 1)}><ArrowDownIcon /></Button>
            <Button type="button" variant="destructive-ghost" size="sm" disabled={steps.length === 1}
              onClick={() => setSteps((prev) => prev.filter((item) => item.id !== step.id))}>제거</Button>
          </CardAction></CardHeader>
          <CardContent><FieldGroup>
            <Field><FieldLabel htmlFor={`${step.id}-kind`}>작업</FieldLabel><Choice id={`${step.id}-kind`} value={step.kind}
              options={STEP_LABELS} onChange={(kind) => update(step.id, { kind })} /></Field>
            {(step.kind === 'add_to_group' || step.kind === 'remove_from_group') &&
              <Field><FieldLabel htmlFor={`${step.id}-group`}>그룹 ID</FieldLabel>
                <Input id={`${step.id}-group`} required list="workflow-groups" value={step.groupId} onChange={(event) => update(step.id, { groupId: event.target.value })} />
              </Field>}
            {step.kind === 'set_user_attribute' && <AttributeFields step={step} onChange={(fields) => update(step.id, fields)} />}
            {step.kind === 'send_webhook' && <Field><FieldLabel htmlFor={`${step.id}-url`}>웹훅 HTTPS 주소</FieldLabel>
              <Input id={`${step.id}-url`} type="url" maxLength={2048} required value={step.url} onChange={(event) => update(step.id, { url: event.target.value })} /></Field>}
            {step.kind === 'revoke_user_sessions' && <p className="text-sm text-muted-foreground">관리자의 세션은 보호해요.</p>}
          </FieldGroup></CardContent>
        </Card>
      </li>)}
    </ol>
    <datalist id="workflow-groups">{groups.data?.groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}</datalist>
    <Button type="button" variant="outline" className="self-start" size="sm" disabled={steps.length >= 10}
      onClick={() => setSteps((prev) => [...prev, stepDraft()])}><PlusIcon data-icon="inline-start" />단계 추가</Button>
    {save.isError && <Failure>저장하지 못했어요. 워크플로 이름과 각 단계의 설정을 확인해 주세요.</Failure>}
  </SaveDialog>
}

function AttributeFields({ step, onChange }: { step: StepDraft; onChange: (fields: Partial<StepDraft>) => void }) {
  const valueId = `${step.id}-value`
  return <>
    <Field><FieldLabel htmlFor={`${step.id}-key`}>속성 이름</FieldLabel><Input id={`${step.id}-key`} required maxLength={64}
      value={step.key} onChange={(event) => onChange({ key: event.target.value })} /></Field>
    <Field><FieldLabel htmlFor={`${step.id}-value-type`}>값 유형</FieldLabel><Choice id={`${step.id}-value-type`} value={step.valueType}
      options={{ string: '텍스트', number: '숫자', boolean: '참 또는 거짓' }}
      onChange={(valueType) => onChange({ valueType, value: valueType === 'boolean' ? 'true' : '' })} /></Field>
    <Field><FieldLabel htmlFor={valueId}>값</FieldLabel>
      {step.valueType === 'string' && <Textarea id={valueId} rows={2} maxLength={512} value={step.value} onChange={(event) => onChange({ value: event.target.value })} />}
      {step.valueType === 'number' && <Input id={valueId} type="number" step="any" required value={step.value} onChange={(event) => onChange({ value: event.target.value })} />}
      {step.valueType === 'boolean' && <Choice id={valueId} value={step.value === 'true' ? 'true' : 'false'} options={{ true: '참', false: '거짓' }}
        onChange={(value) => onChange({ value })} />}
    </Field>
  </>
}

function TriggerDialog({ workflow, onClose, onRun }: { workflow: Workflow; onClose: () => void; onRun: () => Promise<void> }) {
  const trigger = useMutation({
    mutationFn: (targetUserId: string) => apiFetch(`${resourcePath('workflows', workflow.id)}/trigger`, {
      method: 'POST', body: JSON.stringify({ targetUserId: targetUserId.trim() || null }),
    }),
    onSuccess: onRun,
  })
  return <Dialog open onOpenChange={(open) => !open && !trigger.isPending && onClose()}>
    <DialogContent>
      <DialogHeader><DialogTitle>{workflow.name} 테스트 실행</DialogTitle>
        <DialogDescription>지정한 사용자의 그룹과 속성, 세션에 실제 변경을 적용하고 웹훅을 보내요.</DialogDescription></DialogHeader>
      <form className="flex flex-col gap-4" onSubmit={(event) => {
        event.preventDefault()
        trigger.mutate(String(new FormData(event.currentTarget).get('user') ?? ''))
      }}>
        <Field><FieldLabel htmlFor="workflow-test-user">대상 사용자 ID</FieldLabel><Input name="user" id="workflow-test-user" maxLength={256} />
          <FieldDescription>비워 두면 사용자가 필요한 단계를 건너뛰어요.</FieldDescription></Field>
        {trigger.isError && <Failure>테스트를 실행하지 못했어요. 대상 사용자 ID를 확인해 주세요.</Failure>}
        <DialogFooter><Button variant="outline" type="button" disabled={trigger.isPending} onClick={onClose}>취소</Button>
          <Button type="submit" disabled={trigger.isPending}>{trigger.isPending ? '실행 중' : '테스트 실행'}</Button></DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
}

function HistoryDialog({ workflow, onClose }: { workflow: Workflow; onClose: () => void }) {
  const history = useQuery({ queryKey: [...queryKey, 'runs', workflow.id], queryFn: () =>
    apiFetch<{ runs: Run[] }>(`${resourcePath('workflows', workflow.id)}/runs`) })
  return <Dialog open onOpenChange={(open) => !open && onClose()}>
    <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-xl">
      <DialogHeader><DialogTitle>{workflow.name} 실행 기록</DialogTitle>
        <DialogDescription>최근 실행 50건의 단계별 결과를 확인해요.</DialogDescription></DialogHeader>
      {history.isPending && <Skeleton className="h-28 w-full rounded-md" />}
      {history.isError && <Failure>실행 기록을 불러오지 못했어요.</Failure>}
      {history.data?.runs.length === 0 && <p className="text-sm text-muted-foreground">실행 기록이 없어요.</p>}
      {history.data?.runs.map((run) => <Card size="sm" key={run.id}>
        <CardHeader><CardTitle>{formatDateTime(run.created_at)}</CardTitle>
          <CardDescription className="break-all">이벤트 {run.trigger_event_id}</CardDescription><CardAction><StatusBadge status={run.status} /></CardAction></CardHeader>
        <CardContent><ol className="flex flex-col gap-2">{run.step_results.map((step, index) => <li key={step.index ?? index} className="flex flex-wrap items-center gap-2">
          {step.kind && <span>{(step.index ?? index) + 1}. {STEP_LABELS[step.kind]}</span>}<StatusBadge status={step.status} />
          {step.reason && <span className="text-muted-foreground">{STEP_REASONS[step.reason] ?? step.reason}</span>}
        </li>)}</ol></CardContent>
      </Card>)}
    </DialogContent>
  </Dialog>
}
