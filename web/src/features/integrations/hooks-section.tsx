import { useMutation, useQuery } from '@tanstack/react-query'
import { PlayIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ActionsHead, AddButton, ChoiceField, FormDialog, NameCell, NameFields, RowControls, TextCell, TextField } from './connection-parts'
import { errorText, hookBody, NEW_SECRET_NEEDED, originChanged, type HookDraft } from './connection-rules'
import { ListState, SectionHeading } from './hub-parts'
import { StatusBadge, type RunStatus } from './run-status'
import { useFormSave, useItemActions } from './use-connections'

type HookType = 'token.pre_issue' | 'saml.pre_issue' | 'registration.pre_create'
type FailMode = 'fail_closed' | 'fail_open'
type Hook = {
  id: string
  slug: string
  name: string
  hook_type: HookType
  endpoint_url: string
  timeout_ms: number
  fail_mode: FailMode
  enabled: number
  last_invoked_at: string | null
  last_status: RunStatus | null
}
type TestResult = {
  status: RunStatus
  allowed: boolean
  denyReason?: string
  addedClaims: Record<string, unknown>
  addedSamlAttributes: Array<{ name: string; value: string }>
}

const hooksPath = '/api/admin/inline-hooks'
const hooksKey = ['admin', 'integrations', 'inline-hooks'] as const
const hookPath = (hook: Hook) => `${hooksPath}/${encodeURIComponent(hook.slug)}`

const TYPES: Record<HookType, string> = {
  'token.pre_issue': 'OIDC 토큰을 주기 전',
  'saml.pre_issue': 'SAML 응답을 보내기 전',
  'registration.pre_create': '가입 전 (아직 부르지 않아요)',
}
const FAIL_MODES: ReadonlyArray<{ value: FailMode; label: string }> = [
  { value: 'fail_closed', label: '로그인을 막아요' },
  { value: 'fail_open', label: '훅 없이 계속해요' },
]

/** Outside services asked during a sign-in: they may add information or refuse. */
export function HooksSection() {
  const query = useQuery({ queryKey: hooksKey, queryFn: () => apiFetch<{ hooks: Hook[] }>(hooksPath) })
  const hooks = query.data?.hooks ?? []
  const [editing, setEditing] = useState<Hook | 'new' | null>(null)
  const [tested, setTested] = useState<{ hook: Hook; result: TestResult } | null>(null)
  const actions = useItemActions<Hook>({ object: '훅을', path: hookPath, refresh: [hooksKey] })
  const test = useMutation({
    mutationFn: (hook: Hook) => apiFetch<TestResult>(`${hookPath(hook)}/test`, { method: 'POST' }),
    onSuccess: (result, hook) => setTested({ hook, result }),
    onError: (error) => toast.error(errorText(error, '훅을 시험하지 못했어요. 다시 시도해 주세요.')),
    onSettled: actions.reload,
  })
  const add = <AddButton onClick={() => setEditing('new')}>훅 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          title="로그인 중에 외부 서비스에 묻기 (훅)"
          description="앱에 로그인 결과를 보내기 전에 회사의 서비스를 불러요. 그 서비스가 정보를 더하거나 로그인을 막을 수 있어요."
          action={hooks.length ? add : null}
        />
        <ListState
          query={query}
          failed="훅 목록을 불러오지 못했어요."
          empty={hooks.length === 0}
          emptyTitle="추가한 훅이 없어요"
          emptyDescription="훅을 추가하면 로그인할 때마다 회사의 서비스에 먼저 물어봐요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>훅</TableHead>
                <TableHead>부르는 때</TableHead>
                <TableHead>마지막 호출</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {hooks.map((hook) => (
                <TableRow key={hook.id}>
                  <NameCell name={hook.name} enabled={hook.enabled === 1} detail={hook.endpoint_url} />
                  <TextCell title={TYPES[hook.hook_type]}>{TYPES[hook.hook_type]}</TextCell>
                  <LastCall at={hook.last_invoked_at} status={hook.last_status} />
                  <RowControls
                    name={hook.name}
                    enabled={hook.enabled === 1}
                    pending={actions.pending || test.isPending}
                    onToggle={(enabled) => actions.toggle(hook, enabled)}
                    onEdit={() => setEditing(hook)}
                    onDelete={() => actions.askDelete(hook)}
                    menu={[{ label: '시험 호출', icon: <PlayIcon />, onSelect: () => test.mutate(hook) }]}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <HookDialog
          existing={editing === 'new' ? undefined : editing}
          taken={hooks.map((hook) => hook.slug)}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            await actions.reload()
            setEditing(null)
          }}
        />
      ) : null}
      {tested ? <TestResultDialog name={tested.hook.name} result={tested.result} failMode={tested.hook.fail_mode} onClose={() => setTested(null)} /> : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 훅을 삭제할까요?`}
          description="설정과 저장된 서명 비밀키가 지워져요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

export function LastCall({ at, status }: { at: string | null; status?: RunStatus | null }) {
  if (!at) return <TextCell>아직 없어요</TextCell>
  return (
    <TableCell className="text-ink-2">
      <div className="flex flex-col items-start gap-1 tabular-nums">
        {formatDateTime(at)}
        {status ? <StatusBadge status={status} /> : null}
      </div>
    </TableCell>
  )
}

function TestResultDialog({ name, result, failMode, onClose }: { name: string; result: TestResult; failMode: FailMode; onClose: () => void }) {
  const added = [
    ...Object.entries(result.addedClaims).map(([key, value]) => ({ name: key, value: typeof value === 'string' ? value : JSON.stringify(value) })),
    ...result.addedSamlAttributes,
  ]
  const meaning =
    result.status === 'failed'
      ? `훅을 부르지 못했거나 응답을 읽을 수 없었어요. 실제 로그인이라면 ${failMode === 'fail_closed' ? '막혔을' : '훅 없이 계속됐을'} 거예요.`
      : result.allowed
        ? '훅이 로그인을 허용했어요.'
        : '훅이 로그인을 거부했어요.'
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{name} 시험 결과</DialogTitle>
          <DialogDescription>예시 사용자(sample@example.com)로 불러 봤어요. 실제 로그인에는 영향이 없어요.</DialogDescription>
        </DialogHeader>
        <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
          <dt className="text-ink-3">결과</dt>
          <dd className="flex flex-col items-start gap-1">
            <StatusBadge status={result.status} />
            <span className="text-ink-2">{meaning}</span>
          </dd>
          {result.status === 'denied' && result.denyReason ? (
            <>
              <dt className="text-ink-3">거부한 이유</dt>
              <dd className="break-words">{result.denyReason}</dd>
            </>
          ) : null}
          {result.status === 'succeeded' ? (
            <>
              <dt className="text-ink-3">더한 정보</dt>
              <dd className="flex flex-col gap-1 font-mono text-xs break-all">
                {added.length ? added.map((item) => <span key={item.name}>{item.name}: {item.value}</span>) : <span className="font-sans text-[13px]">없음</span>}
              </dd>
            </>
          ) : null}
        </dl>
        <DialogFooter>
          <Button onClick={onClose}>닫기</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

const KNOWN = {
  'Hook slug already exists': '이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.',
  'Inline hook not found': '이미 삭제된 훅이에요. 목록을 다시 확인해 주세요.',
}

function HookDialog({ existing, taken, onClose, onSaved }: { existing?: Hook; taken: string[]; onClose: () => void; onSaved: () => unknown }) {
  const [draft, setDraft] = useState<HookDraft>({
    slug: existing?.slug ?? '',
    name: existing?.name ?? '',
    hookType: existing?.hook_type ?? 'token.pre_issue',
    endpointUrl: existing?.endpoint_url ?? '',
    secret: '',
    timeout: String(existing?.timeout_ms ?? 2500),
    failMode: existing?.fail_mode ?? 'fail_closed',
  })
  const change = (fields: Partial<HookDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const save = useFormSave({
    path: existing ? hookPath(existing) : hooksPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '훅을 저장했어요.' : '훅을 추가했어요. 시험해 본 뒤 켜 주세요.',
    fallback: '훅을 저장하지 못했어요. 주소와 입력한 값을 다시 확인해 주세요.',
    known: KNOWN,
    onSaved,
  })
  const { failure } = save
  // The server calls registration hooks nowhere yet, so a new one cannot choose it.
  const types = (Object.keys(TYPES) as HookType[]).filter((type) => type !== 'registration.pre_create' || existing?.hook_type === type)
  const moved = existing && URL.canParse(draft.endpointUrl) && originChanged(existing.endpoint_url, draft.endpointUrl)

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '훅 추가'}
      description={existing ? '켜져 있으면 저장하는 대로 적용돼요.' : '꺼진 채로 추가돼요. 시험 호출로 확인한 뒤 켜 주세요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(hookBody(draft, existing && { endpointUrl: existing.endpoint_url }, taken))}
      onClose={onClose}
    >
      <NameFields
        prefix="hook"
        name={draft.name}
        slug={draft.slug}
        editing={!!existing}
        slugHint="감사 로그에서 이 훅을 가리키는 이름이에요. 만든 뒤에는 바꿀 수 없어요."
        placeholder="인사 시스템 확인"
        slugPlaceholder="hr-check"
        failure={failure}
        onChange={change}
      />
      <ChoiceField id="hook-type" label="부르는 때" failure={failure} value={draft.hookType as HookType} options={types.map((value) => ({ value, label: TYPES[value] }))} onChange={(hookType) => change({ hookType })} />
      <TextField
        id="hook-endpoint"
        label="부를 주소"
        description="인터넷에서 접속할 수 있는 https 주소예요."
        failure={failure}
        type="url"
        maxLength={2048}
        placeholder="https://hooks.example.com/sign-in"
        value={draft.endpointUrl}
        onChange={(endpointUrl) => change({ endpointUrl })}
      />
      <TextField
        id="hook-secret"
        label="서명 비밀키"
        description={
          moved
            ? NEW_SECRET_NEEDED
            : `받는 쪽이 이 시스템이 보낸 요청인지 확인할 때 써요. X-WorkPass-Hook-Signature 헤더에 서명을 담아요.${existing ? ' 저장되어 있으니 바꿀 때만 입력해 주세요.' : ''}`
        }
        failure={failure}
        type="password"
        autoComplete="new-password"
        maxLength={1024}
        value={draft.secret}
        onChange={(secret) => change({ secret })}
      />
      <TextField
        id="hook-timeout"
        label="기다리는 시간 (밀리초)"
        description="500에서 5000까지예요. 이 시간만큼 로그인이 늦어질 수 있어요."
        failure={failure}
        inputMode="numeric"
        value={draft.timeout}
        onChange={(timeout) => change({ timeout })}
      />
      <ChoiceField id="hook-fail" label="응답이 없으면" failure={failure} value={draft.failMode as FailMode} options={FAIL_MODES} onChange={(failMode) => change({ failMode })} />
    </FormDialog>
  )
}
