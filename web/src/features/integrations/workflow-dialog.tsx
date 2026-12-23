import { useQuery } from '@tanstack/react-query'
import { ArrowDownIcon, ArrowUpIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { FieldDescription, FieldLegend, FieldSet } from '@/components/ui/field'
import { eventLabel } from '@/lib/audit-labels'
import { ChoiceField, ChoiceOrTextField, FormDialog, LoadFailure, TextField } from './connection-parts'
import { stepDraft, workflowBody, type Failure, type StepDraft, type StepKind, type WorkflowDraft } from './connection-rules'
import { allGroupsQuery, useFormSave } from './use-connections'
import { OUTCOMES, STEP_LABELS, type Workflow } from './workflow-labels'

/** Events that always name the person they are about, so every step has somebody to work on. */
const EVENTS = [
  'identity.user.create',
  'identity.user.activation.completed',
  'identity.user.role_change.success_or_failure',
  'identity.user.disable.success_or_failure',
  'identity.user.enable.success_or_failure',
  'identity.user.lockdown',
  'access_request.approved',
  'mfa.admin_reset',
].map((value) => ({ value, label: eventLabel(value) }))
const STEP_KINDS = (Object.keys(STEP_LABELS) as StepKind[]).map((value) => ({ value, label: STEP_LABELS[value] }))
const VALUE_TYPES = [
  { value: 'string', label: '글자' },
  { value: 'number', label: '숫자' },
  { value: 'boolean', label: '참 또는 거짓' },
] as const
const OUTCOME_OPTIONS = [
  { value: 'any', label: '결과와 상관없이' },
  { value: 'success', label: OUTCOMES.success },
  { value: 'failure', label: OUTCOMES.failure },
  { value: 'denied', label: OUTCOMES.denied },
] as const

const workflowsPath = '/api/admin/workflows'

function knownText(message: string): string | undefined {
  if (message === 'Workflow name already exists') return '같은 이름의 자동 작업이 이미 있어요.'
  if (message === 'Workflow not found') return '이미 삭제된 자동 작업이에요. 목록을 다시 확인해 주세요.'
  const step = /^Invalid step (\d+)$/.exec(message)?.[1]
  return step ? `${step}단계에 쓸 수 없는 값이 있어요. 다시 확인해 주세요.` : undefined
}

export function WorkflowDialog({ existing, taken, onClose, onSaved }: { existing?: Workflow; taken: string[]; onClose: () => void; onSaved: () => unknown }) {
  const [draft, setDraft] = useState<WorkflowDraft>(() => ({
    name: existing?.name ?? '',
    trigger: existing?.trigger_event_type ?? '',
    outcome: existing ? (existing.condition_outcome ?? 'any') : 'success',
    steps: existing ? existing.steps.map((step) => stepDraft(crypto.randomUUID(), step)) : [stepDraft(crypto.randomUUID())],
  }))
  const change = (fields: Partial<WorkflowDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const changeStep = (id: string, fields: Partial<StepDraft>) => change({ steps: draft.steps.map((step) => (step.id === id ? { ...step, ...fields } : step)) })
  const move = (index: number, by: number) => {
    const steps = [...draft.steps]
    const [step] = steps.splice(index, 1)
    steps.splice(index + by, 0, step!)
    change({ steps })
  }
  const save = useFormSave({
    path: existing ? `${workflowsPath}/${encodeURIComponent(existing.id)}` : workflowsPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '자동 작업을 저장했어요.' : '자동 작업을 추가했어요. 확인한 뒤 켜 주세요.',
    fallback: '자동 작업을 저장하지 못했어요. 다시 시도해 주세요.',
    known: knownText,
    onSaved,
  })
  const { failure } = save

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '자동 작업 추가'}
      description={existing ? '켜져 있으면 저장하는 대로 적용돼요.' : '꺼진 채로 추가돼요. 지금 실행으로 확인한 뒤 켜 주세요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(workflowBody(draft, taken))}
      onClose={onClose}
    >
      <TextField id="workflow-name" label="이름" failure={failure} maxLength={128} placeholder="새 사용자를 기본 그룹에 넣기" value={draft.name} onChange={(name) => change({ name })} />
      <ChoiceOrTextField
        id="workflow-event"
        label="시작하는 때"
        description="감사 로그에 이 이벤트가 기록되면 시작해요."
        failure={failure}
        value={draft.trigger}
        options={EVENTS}
        placeholder="이벤트 고르기"
        ownLabel="다른 이벤트 직접 입력"
        ownPlaceholder="registration.self_service.created"
        onChange={(trigger) => change({ trigger })}
      />
      <ChoiceField id="workflow-outcome" label="이벤트의 결과" failure={failure} value={draft.outcome} options={OUTCOME_OPTIONS} onChange={(outcome) => change({ outcome })} />
      <FieldSet>
        <FieldLegend variant="label">할 일</FieldLegend>
        <FieldDescription>위에서부터 차례로 해요. 한 단계가 실패해도 다음 단계는 계속해요.</FieldDescription>
        <ol className="flex flex-col divide-y border-y">
          {draft.steps.map((step, index) => (
            <li key={step.id} className="flex flex-col gap-4 py-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-medium text-ink">{index + 1}단계</span>
                <div className="flex">
                  <Button type="button" variant="ghost" size="icon-sm" aria-label={`${index + 1}단계 위로 옮기기`} disabled={index === 0} onClick={() => move(index, -1)}>
                    <ArrowUpIcon />
                  </Button>
                  <Button type="button" variant="ghost" size="icon-sm" aria-label={`${index + 1}단계 아래로 옮기기`} disabled={index === draft.steps.length - 1} onClick={() => move(index, 1)}>
                    <ArrowDownIcon />
                  </Button>
                  <Button
                    type="button"
                    variant="destructive-ghost"
                    size="icon-sm"
                    aria-label={`${index + 1}단계 삭제`}
                    disabled={draft.steps.length === 1}
                    onClick={() => change({ steps: draft.steps.filter((other) => other.id !== step.id) })}
                  >
                    <Trash2Icon />
                  </Button>
                </div>
              </div>
              <StepFields step={step} failure={failure} onChange={(fields) => changeStep(step.id, fields)} />
            </li>
          ))}
        </ol>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="self-start"
          disabled={draft.steps.length >= 10}
          onClick={() => change({ steps: [...draft.steps, stepDraft(crypto.randomUUID())] })}
        >
          <PlusIcon data-icon="inline-start" />
          단계 추가
        </Button>
      </FieldSet>
    </FormDialog>
  )
}

function StepFields({ step, failure, onChange }: { step: StepDraft; failure: Failure | null; onChange: (fields: Partial<StepDraft>) => void }) {
  return (
    <>
      <ChoiceField
        id={`${step.id}-kind`}
        label="할 일"
        description={step.kind === 'revoke_user_sessions' ? '대상이 관리자면 건너뛰어요.' : undefined}
        failure={failure}
        value={step.kind}
        options={STEP_KINDS}
        onChange={(kind) => onChange({ kind })}
      />
      {step.kind === 'add_to_group' || step.kind === 'remove_from_group' ? (
        <GroupField id={`${step.id}-group`} failure={failure} value={step.groupId} onChange={(groupId) => onChange({ groupId })} />
      ) : null}
      {step.kind === 'set_user_attribute' ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField id={`${step.id}-key`} label="속성 이름" failure={failure} maxLength={64} placeholder="department" value={step.key} onChange={(key) => onChange({ key })} />
            <ChoiceField
              id={`${step.id}-type`}
              label="값의 종류"
              failure={failure}
              value={step.valueType}
              options={VALUE_TYPES}
              onChange={(valueType) => onChange({ valueType, value: valueType === 'boolean' ? 'true' : '' })}
            />
          </div>
          {step.valueType === 'boolean' ? (
            <ChoiceField
              id={`${step.id}-value`}
              label="값"
              failure={failure}
              value={step.value === 'true' ? 'true' : 'false'}
              options={[
                { value: 'true', label: '참 (true)' },
                { value: 'false', label: '거짓 (false)' },
              ]}
              onChange={(value) => onChange({ value })}
            />
          ) : (
            <TextField
              id={`${step.id}-value`}
              label="값"
              failure={failure}
              maxLength={512}
              inputMode={step.valueType === 'number' ? 'decimal' : undefined}
              value={step.value}
              onChange={(value) => onChange({ value })}
            />
          )}
        </>
      ) : null}
      {step.kind === 'send_webhook' ? (
        <TextField
          id={`${step.id}-url`}
          label="알릴 주소"
          description="이벤트 이름과 결과, 사용자 ID를 JSON으로 보내요. 이름이나 이메일은 보내지 않아요."
          failure={failure}
          type="url"
          maxLength={2048}
          placeholder="https://hooks.example.com/workpass"
          value={step.url}
          onChange={(url) => onChange({ url })}
        />
      ) : null}
    </>
  )
}

function GroupField({ id, failure, value, onChange }: { id: string; failure: Failure | null; value: string; onChange: (groupId: string) => void }) {
  const groups = useQuery(allGroupsQuery)
  if (groups.isError) return <LoadFailure query={groups}>그룹을 불러오지 못했어요.</LoadFailure>
  const options = (groups.data ?? []).map((group) => ({ value: group.id, label: group.name }))
  if (value && groups.isSuccess && !options.some((option) => option.value === value)) options.push({ value, label: '삭제된 그룹' })
  return (
    <ChoiceField
      id={id}
      label="그룹"
      failure={failure}
      value={value}
      options={options}
      disabled={groups.isPending}
      placeholder={groups.isPending ? '불러오는 중…' : options.length ? '그룹 고르기' : '그룹이 없어요. 먼저 만들어 주세요.'}
      onChange={onChange}
    />
  )
}
