import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { HistoryIcon, PlayIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { PickedPerson } from '@/features/audit/person-picker'
import { apiFetch } from '@/lib/api'
import { eventLabel } from '@/lib/audit-labels'
import { formatDateTime } from '@/lib/format'
import { ActionsHead, AddButton, FormDialog, NameCell, PersonField, RowControls } from './connection-parts'
import { errorText, type Failure } from './connection-rules'
import { LastCall } from './hooks-section'
import { ListState, SectionHeading } from './hub-parts'
import { StatusBadge, type RunStatus } from './run-status'
import { useItemActions } from './use-connections'
import { WorkflowDialog } from './workflow-dialog'
import { OUTCOMES, STEP_LABELS, type Workflow } from './workflow-labels'

type StepResult = { index?: number; kind?: keyof typeof STEP_LABELS; status: RunStatus; reason?: string }
type Run = { id: string; status: RunStatus; trigger_event_id: string; created_at: string; step_results: StepResult[] }

const workflowsPath = '/api/admin/workflows'
const workflowsKey = ['admin', 'integrations', 'workflows'] as const
const workflowPath = (workflow: Workflow) => `${workflowsPath}/${encodeURIComponent(workflow.id)}`

const REASONS: Record<string, string> = {
  administrator_protected: '관리자는 로그아웃시키지 않아요.',
  no_target_user: '이 이벤트에는 대상 사용자가 없어요.',
  target_user_not_found: '대상 사용자를 찾지 못했어요.',
  group_not_found: '그룹이 삭제됐어요.',
  attribute_limits_exceeded: '사용자 속성의 개수나 길이가 한도를 넘었어요.',
  concurrent_attribute_update: '동시에 다른 변경이 있어 속성을 바꾸지 못했어요.',
  signing_key_unavailable: '서버에 서명 키가 없어 보내지 못했어요.',
  run_incomplete: '실행이 도중에 멈췄어요.',
  invalid_workflow_steps: '저장된 단계를 읽지 못했어요.',
  step_failed: '실행하지 못했어요. 주소에 연결되는지 확인해 주세요.',
}
function reasonText(reason: string): string {
  const http = /^webhook_http_(\d+)$/.exec(reason)?.[1]
  return http ? `받는 쪽이 HTTP ${http}(으)로 답했어요.` : (REASONS[reason] ?? reason)
}

/** Things done by themselves after an event of the audit log. */
export function WorkflowsSection() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: workflowsKey, queryFn: () => apiFetch<{ workflows: Workflow[] }>(workflowsPath) })
  const workflows = query.data?.workflows ?? []
  const [editing, setEditing] = useState<Workflow | 'new' | null>(null)
  const [starting, setStarting] = useState<Workflow | null>(null)
  const [history, setHistory] = useState<Workflow | null>(null)
  const actions = useItemActions<Workflow>({ object: '자동 작업을', path: workflowPath, refresh: [workflowsKey] })
  const add = <AddButton onClick={() => setEditing('new')}>자동 작업 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          title="이벤트가 생기면 자동으로 하기 (워크플로)"
          description="사용자를 만들거나 역할이 바뀌는 것 같은 이벤트가 생기면, 정해 둔 일을 순서대로 해요."
          action={workflows.length ? add : null}
        />
        <ListState
          query={query}
          failed="자동 작업 목록을 불러오지 못했어요."
          empty={workflows.length === 0}
          emptyTitle="추가한 자동 작업이 없어요"
          emptyDescription="새 사용자를 그룹에 넣거나, 계정이 잠기면 다른 시스템에 알리는 일을 맡길 수 있어요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>자동 작업</TableHead>
                <TableHead>시작하는 때와 하는 일</TableHead>
                <TableHead>마지막 실행</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {workflows.map((workflow) => {
                const steps = workflow.steps.map((step) => STEP_LABELS[step.kind])
                const event = eventLabel(workflow.trigger_event_type)
                const label = workflow.condition_outcome ? `${event} (${OUTCOMES[workflow.condition_outcome]})` : event
                return (
                  <TableRow key={workflow.id}>
                    <NameCell name={workflow.name} enabled={workflow.enabled === 1} detail={workflow.trigger_event_type} />
                    <TableCell className="text-ink-2">
                      <div className="flex max-w-56 flex-col">
                        <span className="truncate" title={label}>{label}</span>
                        <span className="truncate text-xs text-ink-3" title={steps.join(' → ')}>{steps.length > 1 ? `${steps[0]} 외 ${steps.length - 1}개` : steps[0]}</span>
                      </div>
                    </TableCell>
                    <LastCall at={workflow.last_run_at} />
                    <RowControls
                      name={workflow.name}
                      enabled={workflow.enabled === 1}
                      pending={actions.pending}
                      onToggle={(enabled) => actions.toggle(workflow, enabled)}
                      onEdit={() => setEditing(workflow)}
                      onDelete={() => actions.askDelete(workflow)}
                      menu={[
                        { label: '지금 실행', icon: <PlayIcon />, onSelect: () => setStarting(workflow) },
                        { label: '실행 기록', icon: <HistoryIcon />, onSelect: () => setHistory(workflow) },
                      ]}
                    />
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <WorkflowDialog
          existing={editing === 'new' ? undefined : editing}
          taken={workflows.filter((workflow) => workflow !== editing).map((workflow) => workflow.name)}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            await actions.reload()
            setEditing(null)
          }}
        />
      ) : null}
      {starting ? (
        <StartDialog
          workflow={starting}
          onClose={() => setStarting(null)}
          onDone={async () => {
            await Promise.all([actions.reload(), queryClient.invalidateQueries({ queryKey: [...workflowsKey, starting.id] })])
            setStarting(null)
            setHistory(starting)
          }}
        />
      ) : null}
      {history ? <HistoryDialog workflow={history} onClose={() => setHistory(null)} /> : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 자동 작업을 삭제할까요?`}
          description="설정과 실행 기록이 함께 지워져요. 이미 한 일은 되돌리지 않아요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

function StartDialog({ workflow, onClose, onDone }: { workflow: Workflow; onClose: () => void; onDone: () => unknown }) {
  const [person, setPerson] = useState<PickedPerson | null>(null)
  const [failure, setFailure] = useState<Failure | null>(null)
  const needsPerson = workflow.steps.some((step) => step.kind !== 'send_webhook')
  const start = useMutation({
    mutationFn: () => apiFetch(`${workflowPath(workflow)}/trigger`, { method: 'POST', body: JSON.stringify(person ? { targetUserId: person.id } : {}) }),
    onSuccess: onDone,
    onError: (error) => setFailure({ message: errorText(error, '실행하지 못했어요. 다시 시도해 주세요.', { 'Target user not found': '고른 사용자를 찾지 못했어요. 다시 골라 주세요.' }) }),
  })

  function submit() {
    if (needsPerson && !person) return setFailure({ field: 'workflow-person', message: '대상 사용자를 골라 주세요.' })
    setFailure(null)
    start.mutate()
  }

  return (
    <FormDialog
      title={`${workflow.name} 지금 실행`}
      description="연습이 아니라 정해 둔 일을 실제로 해요. 꺼져 있어도 실행돼요."
      pending={start.isPending}
      failure={failure}
      submitLabel="실행"
      onSubmit={submit}
      onClose={onClose}
    >
      <ol className="flex flex-col gap-1 text-[13px] text-ink-2">
        {workflow.steps.map((step, index) => (
          <li key={index}>{index + 1}. {STEP_LABELS[step.kind]}</li>
        ))}
      </ol>
      <PersonField
        id="workflow-person"
        label={needsPerson ? '대상 사용자' : '대상 사용자 (선택)'}
        description="이 사용자에게 이벤트가 생긴 것처럼 실행해요."
        failure={failure}
        value={person}
        onChange={setPerson}
      />
    </FormDialog>
  )
}

function HistoryDialog({ workflow, onClose }: { workflow: Workflow; onClose: () => void }) {
  const query = useQuery({ queryKey: [...workflowsKey, workflow.id], queryFn: () => apiFetch<{ runs: Run[] }>(`${workflowPath(workflow)}/runs`) })
  const runs = query.data?.runs ?? []
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{workflow.name} 실행 기록</DialogTitle>
          <DialogDescription>최근 50번까지 볼 수 있어요.</DialogDescription>
        </DialogHeader>
        <ListState
          query={query}
          failed="실행 기록을 불러오지 못했어요."
          empty={runs.length === 0}
          emptyTitle="아직 실행한 적이 없어요"
          emptyDescription="켜 두면 이벤트가 생길 때마다 여기에 기록돼요."
        >
          <ul className="flex flex-col divide-y rounded-lg border">
            {runs.map((run) => (
              <li key={run.id} className="flex flex-col gap-2 px-4 py-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium text-ink tabular-nums">{formatDateTime(run.created_at)}</span>
                  <StatusBadge status={run.status} />
                </div>
                <ol className="flex flex-col gap-1 text-[13px] text-ink-2">
                  {run.step_results.map((step, index) => (
                    <li key={index} className="flex flex-wrap gap-x-2">
                      <span>{step.kind ? `${index + 1}. ${STEP_LABELS[step.kind]}` : null}</span>
                      {step.reason ? <span className="text-ink-3">{reasonText(step.reason)}</span> : <span className="text-ink-3">완료</span>}
                    </li>
                  ))}
                </ol>
              </li>
            ))}
          </ul>
        </ListState>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
