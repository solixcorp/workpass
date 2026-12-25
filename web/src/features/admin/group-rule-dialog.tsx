import { useMutation, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, UsersIcon, XIcon } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { ApiError, apiFetch } from '@/lib/api'
import {
  changeField,
  conditionProblem,
  emptyCondition,
  FIELD_LABELS,
  hasValueKind,
  MAX_CONDITIONS,
  OPERATOR_LABELS,
  ROLE_CHOICES,
  roleChoice,
  ruleBody,
  ruleToForm,
  withRole,
  type ConditionForm,
  type FieldKind,
  type GroupRule,
  type RuleForm,
  type RuleOperator,
  type RulePreview,
} from '@/lib/group-rules'
import { groupRulesKey, serverText, usePeople, type Group } from './people-data'

const KIND_LABELS: Record<ConditionForm['kind'], string> = { string: '문자', number: '숫자', boolean: '참/거짓' }

const VALUE_PLACEHOLDERS: Record<FieldKind, string> = {
  emailDomain: 'example.com',
  email: 'name@example.com',
  name: '홍길동',
  role: '',
  attribute: '값',
}

/** What a preview answers for: when any of it changes, the shown preview no longer holds. */
const previewKey = (form: RuleForm) => JSON.stringify([form.conditions, form.matchMode, form.excludedUserIds])

/** Makes or changes one rule. Mount it when it opens, so it starts from the rule as it is. */
export function GroupRuleDialog({ rule, groups, onClose }: { rule: GroupRule | null; groups: Group[]; onClose: () => void }) {
  const queryClient = useQueryClient()
  const known = new Set(groups.map((group) => group.id))
  const gone = rule ? rule.targetGroupIds.filter((id) => !known.has(id)).length : 0
  const [form, setForm] = useState<RuleForm>(() => {
    const start = ruleToForm(rule)
    // The server refuses a rule that names a deleted group.
    return { ...start, targetGroupIds: start.targetGroupIds.filter((id) => known.has(id)) }
  })
  const [checked, setChecked] = useState(false)
  const [nameTaken, setNameTaken] = useState<string | null>(null)
  const [preview, setPreview] = useState<{ key: string; result: RulePreview } | null>(null)
  const { people: excluded } = usePeople(form.excludedUserIds)

  const problems = form.conditions.map(conditionProblem)
  const nameProblem = !form.name.trim() ? '규칙 이름을 입력하세요.' : nameTaken === form.name.trim() ? '같은 이름의 규칙이 이미 있어요.' : null
  const groupProblem = form.targetGroupIds.length ? null : '넣을 그룹을 하나 이상 고르세요.'
  const shown = preview && preview.key === previewKey(form) ? preview.result : null

  // The answer comes in at the foot of a long form; bring it into view.
  const answer = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (preview) answer.current?.scrollIntoView({ block: 'nearest' })
  }, [preview])

  const patch = (next: Partial<RuleForm>) => setForm((current) => ({ ...current, ...next }))
  const setCondition = (index: number, next: ConditionForm) => patch({ conditions: form.conditions.map((entry, i) => (i === index ? next : entry)) })

  const look = useMutation({
    mutationFn: async (draft: RuleForm) => {
      // The preview is about people only, but the server wants some group in every rule.
      const body = ruleBody({ ...draft, targetGroupIds: draft.targetGroupIds.length ? draft.targetGroupIds : ['preview'] }, false)
      const result = await apiFetch<RulePreview>('/api/admin/group-rules/preview', { method: 'POST', body: JSON.stringify({ ...body, name: body.name || 'preview' }) })
      return { key: previewKey(draft), result }
    },
    onSuccess: setPreview,
  })

  const save = useMutation({
    mutationFn: () =>
      apiFetch(rule ? `/api/admin/group-rules/${rule.id}` : '/api/admin/group-rules', {
        method: rule ? 'PUT' : 'POST',
        body: JSON.stringify(ruleBody(form, rule?.enabled ?? false)),
      }),
    onSuccess: async () => {
      toast.success(!rule ? '규칙을 만들었어요. 켜면 적용돼요.' : rule.enabled ? '규칙을 저장하고 바로 적용했어요.' : '규칙을 저장했어요.')
      onClose()
      await queryClient.invalidateQueries({ queryKey: groupRulesKey })
      if (rule?.enabled) await queryClient.invalidateQueries({ queryKey: ['admin', 'group'] })
    },
    onError: (cause: unknown) => {
      if (cause instanceof ApiError && cause.status === 409) setNameTaken(form.name.trim())
    },
  })
  const saveError = save.error && !(save.error instanceof ApiError && save.error.status === 409) ? save.error : null

  function runPreview(draft: RuleForm) {
    setChecked(true)
    if (draft.conditions.every((entry) => conditionProblem(entry) === null)) look.mutate(draft)
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    setChecked(true)
    if (!nameProblem && !groupProblem && problems.every((problem) => problem === null)) save.mutate()
  }

  const nameError = nameProblem && (checked || nameTaken) ? nameProblem : null

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{rule ? '자동 배정 규칙 수정' : '자동 배정 규칙 추가'}</DialogTitle>
          <DialogDescription>조건에 맞는 사용자를 고른 그룹에 자동으로 넣어요.</DialogDescription>
        </DialogHeader>

        <form id="group-rule" onSubmit={submit} noValidate>
          <FieldGroup className="gap-6">
            <Field data-invalid={nameError ? true : undefined}>
              <FieldLabel htmlFor="rule-name">규칙 이름</FieldLabel>
              <Input
                id="rule-name"
                autoComplete="off"
                maxLength={128}
                value={form.name}
                aria-invalid={nameError ? true : undefined}
                aria-describedby={nameError ? 'rule-name-error' : undefined}
                onChange={(event) => patch({ name: event.target.value })}
              />
              {nameError ? <FieldError id="rule-name-error">{nameError}</FieldError> : null}
            </Field>

            <FieldSet>
              <FieldLegend variant="label">조건</FieldLegend>
              {form.conditions.length > 1 ? (
                <Select value={form.matchMode} onValueChange={(next) => patch({ matchMode: next as RuleForm['matchMode'] })}>
                  <SelectTrigger aria-label="조건을 묶는 방법" className="w-full sm:w-64">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="all">모든 조건에 맞는 사용자</SelectItem>
                      <SelectItem value="any">하나라도 맞는 사용자</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              ) : null}
              <div className="flex flex-col gap-4 sm:gap-2">
                {form.conditions.map((condition, index) => (
                  <ConditionRow
                    key={index}
                    number={index + 1}
                    condition={condition}
                    problem={checked ? problems[index]! : null}
                    onChange={(next) => setCondition(index, next)}
                    onRemove={form.conditions.length > 1 ? () => patch({ conditions: form.conditions.filter((_, i) => i !== index) }) : undefined}
                  />
                ))}
              </div>
              <div>
                <Button type="button" variant="outline" size="sm" disabled={form.conditions.length >= MAX_CONDITIONS} onClick={() => patch({ conditions: [...form.conditions, emptyCondition()] })}>
                  <PlusIcon data-icon="inline-start" />조건 추가
                </Button>
              </div>
              <FieldDescription>비활성 사용자는 조건에 맞아도 넣지 않아요. 이름과 속성은 대소문자까지 같아야 해요.</FieldDescription>
            </FieldSet>

            <FieldSet>
              <FieldLegend variant="label">넣을 그룹</FieldLegend>
              {gone ? (
                <Alert variant="warning">
                  <AlertDescription>이 규칙이 가리키던 그룹 {gone}개가 삭제됐어요. 저장하면 규칙에서도 빠져요.</AlertDescription>
                </Alert>
              ) : null}
              {groups.length ? (
                <FieldGroup data-slot="checkbox-group" className="grid max-h-44 gap-3 overflow-y-auto rounded-md border p-3.5 sm:grid-cols-2">
                  {groups.map((group) => (
                    <Field key={group.id} orientation="horizontal">
                      <Checkbox
                        id={`rule-group-${group.id}`}
                        checked={form.targetGroupIds.includes(group.id)}
                        onCheckedChange={(on) =>
                          patch({ targetGroupIds: on === true ? [...form.targetGroupIds, group.id] : form.targetGroupIds.filter((id) => id !== group.id) })
                        }
                      />
                      <FieldLabel htmlFor={`rule-group-${group.id}`} className="min-w-0 break-all">{group.name}</FieldLabel>
                    </Field>
                  ))}
                </FieldGroup>
              ) : (
                <p className="text-sm text-ink-2">그룹이 없어요. 그룹 목록에서 먼저 만드세요.</p>
              )}
              {checked && groupProblem ? <FieldError>{groupProblem}</FieldError> : null}
            </FieldSet>

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="rule-remove">조건에서 벗어나면 그룹에서 빼기</FieldLabel>
                <FieldDescription>이 규칙이 넣은 멤버만 빼요. 직접 넣은 멤버는 그대로 있어요.</FieldDescription>
              </FieldContent>
              <Switch id="rule-remove" checked={form.removeWhenUnmatched} onCheckedChange={(on) => patch({ removeWhenUnmatched: on })} />
            </Field>

            {form.excludedUserIds.length ? (
              <FieldSet>
                <FieldLegend variant="label">조건에 맞아도 넣지 않는 사용자</FieldLegend>
                <ul className="flex flex-col divide-y rounded-md border">
                  {form.excludedUserIds.map((id) => {
                    const person = excluded.get(id)
                    return (
                      <PersonLine key={id} name={person?.name ?? '사용자'} email={person?.email ?? id}>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          aria-label={`${person?.email ?? id} 제외 취소`}
                          onClick={() => patch({ excludedUserIds: form.excludedUserIds.filter((entry) => entry !== id) })}
                        >
                          제외 취소
                        </Button>
                      </PersonLine>
                    )
                  })}
                </ul>
              </FieldSet>
            ) : null}

            <div ref={answer} className="flex flex-col gap-3" aria-live="polite">
              <div>
                <Button type="button" variant="outline" size="sm" disabled={look.isPending} onClick={() => runPreview(form)}>
                  {look.isPending ? <Spinner data-icon="inline-start" /> : <UsersIcon data-icon="inline-start" />}
                  누가 맞는지 미리 보기
                </Button>
              </div>
              {look.error ? (
                <Alert variant="destructive">
                  <AlertDescription>{serverText(look.error, '미리 보기를 불러오지 못했어요. 잠시 후 다시 시도하세요.')}</AlertDescription>
                </Alert>
              ) : null}
              {shown ? (
                shown.matchedCount === 0 ? (
                  <p className="text-sm text-ink-2">지금은 조건에 맞는 사용자가 없어요.</p>
                ) : (
                  <div className="flex flex-col gap-2">
                    <p className="text-sm text-ink">지금 조건에 맞는 사용자는 {shown.matchedCount.toLocaleString('ko-KR')}명이에요.</p>
                    <ul className="flex max-h-56 flex-col divide-y overflow-y-auto rounded-md border">
                      {shown.sampleUsers.map((user) => (
                        <PersonLine key={user.id} name={user.name} email={user.email}>
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            aria-label={`${user.email} 제외`}
                            disabled={look.isPending}
                            onClick={() => {
                              const next = { ...form, excludedUserIds: [...form.excludedUserIds, user.id] }
                              setForm(next)
                              runPreview(next)
                            }}
                          >
                            제외
                          </Button>
                        </PersonLine>
                      ))}
                    </ul>
                    {shown.matchedCount > shown.sampleUsers.length ? (
                      <p className="text-[13px] text-ink-2">이메일 순서로 {shown.sampleUsers.length}명까지 보여요. {(shown.matchedCount - shown.sampleUsers.length).toLocaleString('ko-KR')}명이 더 있어요.</p>
                    ) : null}
                  </div>
                )
              ) : null}
            </div>

            {rule?.enabled ? (
              <Alert role="note">
                <AlertDescription>켜져 있는 규칙이라 저장하면 그룹 멤버가 바로 바뀌어요.</AlertDescription>
              </Alert>
            ) : null}
            {saveError ? (
              <Alert variant="destructive">
                <AlertDescription>{serverText(saveError, '규칙을 저장하지 못했어요. 고른 그룹이 아직 있는지 확인하고 다시 시도하세요.')}</AlertDescription>
              </Alert>
            ) : null}
          </FieldGroup>
        </form>

        <DialogFooter>
          <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>취소</Button>
          <Button type="submit" form="group-rule" disabled={save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            {rule ? '저장' : '추가'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function PersonLine({ name, email, children }: { name: string; email: string; children: React.ReactNode }) {
  return (
    <li className="flex items-center justify-between gap-3 py-1.5 pr-1.5 pl-3.5">
      <span className="flex min-w-0 flex-col">
        <span className="text-sm font-medium wrap-anywhere text-ink">{name}</span>
        <span className="text-xs wrap-anywhere text-ink-3">{email}</span>
      </span>
      {children}
    </li>
  )
}

function Choice<T extends string>({ label, value, options, onChange, className }: { label: string; value: T; options: Array<{ value: T; label: string }>; onChange: (next: T) => void; className?: string }) {
  return (
    <Select value={value} onValueChange={(next) => onChange(next as T)}>
      <SelectTrigger aria-label={label} className={className ?? 'w-full'}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {options.map((option) => (
            <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  )
}

const FIELD_OPTIONS = (Object.keys(FIELD_LABELS) as FieldKind[]).map((value) => ({ value, label: FIELD_LABELS[value] }))
const OPERATOR_OPTIONS = (Object.keys(OPERATOR_LABELS) as RuleOperator[]).map((value) => ({ value, label: OPERATOR_LABELS[value] }))
const KIND_OPTIONS = (Object.keys(KIND_LABELS) as ConditionForm['kind'][]).map((value) => ({ value, label: KIND_LABELS[value] }))

/** One condition: what is looked at, how it is compared, and with what. */
function ConditionRow({
  number,
  condition,
  problem,
  onChange,
  onRemove,
}: {
  number: number
  condition: ConditionForm
  problem: string | null
  onChange: (next: ConditionForm) => void
  onRemove?: () => void
}) {
  const set = (next: Partial<ConditionForm>) => onChange({ ...condition, ...next })
  const role = condition.field === 'role' ? roleChoice(condition) : null
  const name = `조건 ${number}`
  const errorId = `rule-condition-${number}-error`
  const invalid = problem ? true : undefined

  return (
    <div role="group" aria-label={name} className="flex flex-col gap-1.5">
      <div className="flex items-start gap-1.5">
        <div className="grid min-w-0 flex-1 gap-2 sm:grid-cols-[9.5rem_minmax(0,1fr)]">
          <Choice label={`${name} 항목`} value={condition.field} options={FIELD_OPTIONS} onChange={(field) => onChange(changeField(field))} />
          <div className="flex min-w-0 flex-wrap gap-2">
            {role !== null ? (
              <Choice label={`${name} 역할`} value={role} options={ROLE_CHOICES.map((entry) => ({ value: entry.key, label: entry.label }))} onChange={(key) => onChange(withRole(condition, key))} />
            ) : (
              <>
                {condition.field === 'attribute' ? (
                  <Input
                    aria-label={`${name} 속성 이름`}
                    placeholder="속성 이름, 예: department"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full font-mono"
                    value={condition.attribute}
                    aria-invalid={invalid}
                    aria-describedby={problem ? errorId : undefined}
                    onChange={(event) => set({ attribute: event.target.value })}
                  />
                ) : null}
                <Choice label={`${name} 비교`} className="w-full sm:w-40" value={condition.operator} options={OPERATOR_OPTIONS} onChange={(operator) => set({ operator })} />
                {hasValueKind(condition) ? (
                  <Choice
                    label={`${name} 값 종류`}
                    className="w-28"
                    value={condition.kind}
                    options={KIND_OPTIONS}
                    onChange={(kind) => set({ kind, value: kind === 'boolean' ? 'true' : condition.kind === 'boolean' ? '' : condition.value })}
                  />
                ) : null}
                {hasValueKind(condition) && condition.kind === 'boolean' ? (
                  <Choice label={`${name} 값`} className="min-w-28 flex-1" value={condition.value} options={[{ value: 'true', label: '참' }, { value: 'false', label: '거짓' }]} onChange={(value) => set({ value })} />
                ) : (
                  <Input
                    aria-label={`${name} 값`}
                    placeholder={condition.operator === 'in' ? '쉼표로 나눠 입력하세요' : VALUE_PLACEHOLDERS[condition.field]}
                    autoComplete="off"
                    spellCheck={false}
                    className="min-w-32 flex-1"
                    inputMode={hasValueKind(condition) && condition.kind === 'number' ? 'decimal' : undefined}
                    value={condition.value}
                    aria-invalid={invalid}
                    aria-describedby={problem ? errorId : undefined}
                    onChange={(event) => set({ value: event.target.value })}
                  />
                )}
              </>
            )}
          </div>
        </div>
        {onRemove ? (
          <Button type="button" variant="ghost" size="icon" aria-label={`${name} 삭제`} onClick={onRemove}>
            <XIcon />
          </Button>
        ) : null}
      </div>
      {problem ? <FieldError id={errorId}>{problem}</FieldError> : null}
    </div>
  )
}
