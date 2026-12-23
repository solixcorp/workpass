import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, RefreshCwIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge, type BadgeVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { prepareJob, serverText, SLUG_HINT, slugProblem, suggestSlug } from './forms'
import { ConnectDialog, DeleteButton, FormFailure, ListState, SectionHeading, TURN_OFF_FIRST } from './hub-parts'

type Agent = { id: string; slug: string; name: string; application_slug: string | null; enabled: number; last_poll_at: string | null }
type JobAction = 'create_user' | 'update_user' | 'deactivate_user' | 'sync_group'
type Job = {
  id: string
  action: JobAction
  target_external_id: string | null
  status: 'pending' | 'leased' | 'succeeded' | 'failed'
  attempts: number
  last_error: string | null
  updated_at: string
}
type Application = { slug: string; name: string }

const path = '/api/admin/opp-agents'
const key = ['admin', 'integrations', 'opp-agents'] as const
const agentPath = (slug: string) => `${path}/${encodeURIComponent(slug)}`

const ACTIONS: Record<JobAction, string> = {
  create_user: '계정 만들기',
  update_user: '계정 수정',
  deactivate_user: '계정 끄기',
  sync_group: '그룹 맞추기',
}
const STATUS: Record<Job['status'], { label: string; variant: BadgeVariant }> = {
  pending: { label: '대기', variant: 'info' },
  leased: { label: '처리 중', variant: 'info' },
  succeeded: { label: '성공', variant: 'success' },
  failed: { label: '실패', variant: 'destructive' },
}

/** Agents that run inside the company network and carry account changes to systems nothing outside can reach. */
export function OppAgentsTab() {
  const client = useQueryClient()
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ agents: Agent[] }>(path) })
  const applications = useQuery({
    queryKey: ['admin', 'integrations', 'applications'],
    queryFn: async () => (await apiFetch<{ applications: Application[] }>('/api/admin/applications')).applications,
  })
  const [creating, setCreating] = useState(false)
  const [token, setToken] = useState<{ name: string; value: string } | null>(null)
  const [jobsOf, setJobsOf] = useState<Agent | null>(null)
  const [deleting, setDeleting] = useState<Agent | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey: ['admin', 'integrations'] })
  const agents = query.data?.agents ?? []
  const appName = (slug: string) => applications.data?.find((app) => app.slug === slug)?.name ?? slug

  const toggle = useMutation({
    mutationFn: (agent: Agent) => apiFetch(`${agentPath(agent.slug)}/${agent.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: (_result, agent) => toast.success(agent.enabled ? `${agent.name}을(를) 껐어요. 작업을 가져갈 수 없어요.` : `${agent.name}을(를) 켰어요.`),
    onError: (error) => toast.error(serverText(error, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (agent: Agent) => apiFetch(agentPath(agent.slug), { method: 'DELETE' }),
    onSuccess: () => {
      setDeleting(null)
      toast.success('에이전트를 삭제했어요.')
    },
    onError: (error) => {
      setDeleting(null)
      toast.error(error instanceof ApiError && error.status === 409 ? TURN_OFF_FIRST : '삭제하지 못했어요.')
    },
    onSettled: refresh,
  })
  const busy = toggle.isPending || remove.isPending

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        title="사내 서버 에이전트 (온프레미스 프로비저닝)"
        description="사내망에 설치한 에이전트가 WorkPass에서 작업을 가져가, 밖에서 닿지 않는 시스템의 계정을 만들고 고쳐요."
        action={
          <Button variant="outline" size="sm" onClick={() => setCreating(true)}>
            <PlusIcon data-icon="inline-start" />
            에이전트 추가
          </Button>
        }
      />
      <ListState
        query={query}
        failed="에이전트 목록을 불러오지 못했어요."
        empty={agents.length === 0}
        emptyTitle="에이전트가 없어요"
        emptyDescription="에이전트를 추가하면 사내 서버에 넣을 토큰을 드려요."
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>이름</TableHead>
              <TableHead>앱</TableHead>
              <TableHead>마지막 연결</TableHead>
              <TableHead className="bg-background sm:sticky sm:right-0">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {agents.map((agent) => (
              <TableRow key={agent.id}>
                <TableCell>
                  <div className="flex flex-col">
                    <span className="font-medium text-ink">{agent.name}</span>
                    <span className="font-mono text-xs text-ink-3">{agent.slug}</span>
                  </div>
                </TableCell>
                <TableCell className="text-ink-2">{agent.application_slug ? appName(agent.application_slug) : '—'}</TableCell>
                <TableCell className="text-ink-2 tabular-nums">{agent.last_poll_at ? formatDateTime(agent.last_poll_at) : '아직 연결 안 됨'}</TableCell>
                <TableCell className="bg-background sm:sticky sm:right-0">
                  <div className="flex items-center gap-1.5">
                    <Switch aria-label={`${agent.name} 사용`} checked={Boolean(agent.enabled)} disabled={busy} onCheckedChange={() => toggle.mutate(agent)} />
                    <Button variant="outline" size="sm" className="ml-1" onClick={() => setJobsOf(agent)}>
                      작업
                    </Button>
                    <DeleteButton label={`${agent.name} 삭제`} blocked={agent.enabled ? TURN_OFF_FIRST : null} disabled={busy} onClick={() => setDeleting(agent)} />
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      {creating ? (
        <AgentDialog
          taken={agents.map((agent) => agent.slug)}
          applications={applications.data ?? []}
          onClose={() => setCreating(false)}
          onCreated={async (name, value) => {
            setCreating(false)
            setToken({ name, value })
            await refresh()
          }}
        />
      ) : null}
      {token ? (
        <ConnectDialog
          once
          title={`${token.name} 연결 정보`}
          description="사내 서버의 에이전트 설정에 넣으세요. 토큰은 지금만 볼 수 있고, 잃어버리면 에이전트를 새로 추가해야 해요."
          fields={[
            { label: '에이전트 토큰', value: token.value },
            { label: '작업을 가져가는 주소', value: `${window.location.origin}/api/opp/poll` },
          ]}
          onClose={() => setToken(null)}
        />
      ) : null}
      {jobsOf ? <JobsDialog agent={jobsOf} onClose={() => setJobsOf(null)} /> : null}
      <ConfirmDialog
        open={deleting !== null}
        title={`${deleting?.name ?? ''} 에이전트를 삭제할까요?`}
        description="토큰이 바로 못 쓰게 되고 기다리던 작업과 기록도 함께 지워져요. 되돌릴 수 없어요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onCancel={() => setDeleting(null)}
        onConfirm={() => deleting && remove.mutate(deleting)}
      />
    </section>
  )
}

const NO_APP = 'none'

function AgentDialog({
  taken,
  applications,
  onClose,
  onCreated,
}: {
  taken: string[]
  applications: Application[]
  onClose: () => void
  onCreated: (name: string, token: string) => Promise<unknown>
}) {
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTyped, setSlugTyped] = useState(false)
  const [application, setApplication] = useState(NO_APP)
  const [failure, setFailure] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      apiFetch<{ agentToken: string }>(path, {
        method: 'POST',
        body: JSON.stringify({ slug, name: name.trim(), ...(application === NO_APP ? {} : { applicationSlug: application }) }),
      }),
    onSuccess: (result) => onCreated(name.trim(), result.agentToken),
    onError: (error) => setFailure(error instanceof ApiError && error.status === 409 ? '이미 쓰고 있는 식별자예요.' : serverText(error, '에이전트를 추가하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = name.trim() ? slugProblem(slug, taken) : '이름을 입력하세요.'
    setFailure(problem)
    if (!problem) create.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !create.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>에이전트 추가</DialogTitle>
          <DialogDescription>추가하면 켜진 상태로 시작하고, 다음 화면에서 토큰을 한 번 보여 줘요.</DialogDescription>
        </DialogHeader>
        <form id="agent-form" noValidate onSubmit={submit}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="agent-name">이름</FieldLabel>
              <Input
                id="agent-name"
                autoComplete="off"
                maxLength={200}
                value={name}
                onChange={(event) => {
                  setName(event.target.value)
                  if (!slugTyped) setSlug(suggestSlug(event.target.value))
                }}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="agent-slug">식별자</FieldLabel>
              <Input
                id="agent-slug"
                autoComplete="off"
                spellCheck={false}
                maxLength={63}
                placeholder="hq-server"
                value={slug}
                onChange={(event) => {
                  setSlugTyped(true)
                  setSlug(event.target.value)
                }}
              />
              <FieldDescription>{SLUG_HINT}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="agent-app">어느 앱의 계정인가요 (선택)</FieldLabel>
              <Select value={application} onValueChange={setApplication}>
                <SelectTrigger id="agent-app" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value={NO_APP}>정하지 않음</SelectItem>
                    {applications.map((app) => (
                      <SelectItem key={app.slug} value={app.slug}>
                        {app.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          </FieldGroup>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={create.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="agent-form" disabled={create.isPending}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            추가
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** What waits for this agent and how the last hundred jobs went. */
function JobsDialog({ agent, onClose }: { agent: Agent; onClose: () => void }) {
  const [sending, setSending] = useState(false)
  const query = useQuery({ queryKey: [...key, agent.slug, 'jobs'], queryFn: () => apiFetch<{ jobs: Job[] }>(`${agentPath(agent.slug)}/jobs`) })
  const jobs = query.data?.jobs ?? []

  if (sending) return <SendJobDialog agent={agent} onClose={() => setSending(false)} />
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{agent.name} 작업</DialogTitle>
          <DialogDescription>최근 100건이에요. 에이전트가 가져가 3번 실패하면 멈춰요.</DialogDescription>
        </DialogHeader>
        <div className="flex justify-end">
          <Button variant="ghost" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
            {query.isFetching ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
            새로고침
          </Button>
        </div>
        <ListState
          query={query}
          failed="작업을 불러오지 못했어요."
          empty={jobs.length === 0}
          emptyTitle="작업이 없어요"
          emptyDescription="작업을 보내면 에이전트가 다음에 연결할 때 가져가요."
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>작업</TableHead>
                <TableHead>결과</TableHead>
                <TableHead>시도</TableHead>
                <TableHead>마지막 변화</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobs.map((job) => (
                <TableRow key={job.id}>
                  <TableCell>
                    <div className="flex flex-col">
                      <span className="font-medium text-ink">{ACTIONS[job.action]}</span>
                      {job.target_external_id ? <span className="font-mono text-xs text-ink-3">{job.target_external_id}</span> : null}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-64 whitespace-normal">
                    <Badge variant={STATUS[job.status].variant}>{STATUS[job.status].label}</Badge>
                    {job.last_error ? (
                      <span className="mt-1 block text-xs break-words text-danger-text">{job.last_error === 'Lease expired' ? '에이전트가 제시간에 답하지 않았어요.' : job.last_error}</span>
                    ) : null}
                  </TableCell>
                  <TableCell className="text-ink-2 tabular-nums">{job.attempts}번</TableCell>
                  <TableCell className="text-ink-2 tabular-nums">{formatDateTime(job.updated_at)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
        <DialogFooter>
          <Button variant="outline" onClick={() => setSending(true)}>
            작업 보내기
          </Button>
          <Button onClick={onClose}>닫기</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function SendJobDialog({ agent, onClose }: { agent: Agent; onClose: () => void }) {
  const client = useQueryClient()
  const [action, setAction] = useState<JobAction>('create_user')
  const [target, setTarget] = useState('')
  const [payload, setPayload] = useState('{\n  "email": ""\n}')
  const [failure, setFailure] = useState<string | null>(null)

  const send = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiFetch(`${agentPath(agent.slug)}/enqueue`, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success('작업을 넣었어요. 에이전트가 다음에 연결할 때 가져가요.')
      await client.invalidateQueries({ queryKey: [...key, agent.slug, 'jobs'] })
      onClose()
    },
    onError: (error) => setFailure(serverText(error, '작업을 넣지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareJob(action, target, payload)
    setFailure(prepared.error)
    if (prepared.error === null) send.mutate(prepared.body)
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !send.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{agent.name}에 작업 보내기</DialogTitle>
          <DialogDescription>에이전트가 제대로 처리하는지 시험하거나, 빠진 계정을 직접 맞출 때 써요.</DialogDescription>
        </DialogHeader>
        <form id="job-form" noValidate onSubmit={submit}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="job-action">할 일</FieldLabel>
              <Select value={action} onValueChange={(value) => setAction(value as JobAction)}>
                <SelectTrigger id="job-action" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {Object.entries(ACTIONS).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="job-target">사내 시스템의 계정 ID (선택)</FieldLabel>
              <Input id="job-target" autoComplete="off" spellCheck={false} maxLength={512} value={target} onChange={(event) => setTarget(event.target.value)} />
              <FieldDescription>이미 있는 계정이나 그룹을 고칠 때 적으세요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="job-payload">보낼 내용 (JSON)</FieldLabel>
              <Textarea id="job-payload" rows={5} spellCheck={false} className="font-mono text-[13px]" value={payload} onChange={(event) => setPayload(event.target.value)} />
              <FieldDescription>형식은 설치한 에이전트가 정해요.</FieldDescription>
            </Field>
          </FieldGroup>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={send.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="job-form" disabled={send.isPending}>
            {send.isPending ? <Spinner data-icon="inline-start" /> : null}
            보내기
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
