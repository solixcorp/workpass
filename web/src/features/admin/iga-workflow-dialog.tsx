import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowDownIcon, ArrowUpIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import type { PickedPerson } from '@/features/audit/person-picker'
import { apiFetch } from '@/lib/api'
import { appSubject, MAX_GRANT_HOURS, MAX_STAGES, prepareWorkflow, refusalText, type Workflow, type WorkflowDraft } from '@/lib/governance'
import { moved } from '@/lib/registration'
import { appRowsQuery, groupNamesQuery } from './governance-data'
import { GroupChecklist, PeopleField } from './people'

type Stage = { key: string; name: string; people: PickedPerson[]; groups: string[]; approvals: string }
const newStage = (): Stage => ({ key: crypto.randomUUID(), name: '', people: [], groups: [], approvals: '1' })

export function WorkflowDialog({ open, existing, onClose }: { open: boolean; existing: Workflow[]; onClose: () => void }) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      {/* Several steps of typing: a stray click beside the dialog must not throw them away. */}
      <DialogContent className="sm:max-w-xl" onInteractOutside={(event) => event.preventDefault()}>
        {open ? <WorkflowForm existing={existing} onClose={onClose} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function WorkflowForm({ existing, onClose }: { existing: Workflow[]; onClose: () => void }) {
  const queryClient = useQueryClient()
  const groups = useQuery(groupNamesQuery)
  const apps = useQuery(appRowsQuery)
  const [name, setName] = useState('')
  const [kind, setKind] = useState<'app' | 'group'>('app')
  const [subject, setSubject] = useState('')
  const [hours, setHours] = useState('8')
  const [stages, setStages] = useState<Stage[]>(() => [newStage()])
  const [chatops, setChatops] = useState<WorkflowDraft['chatops']>('none')
  const [webhook, setWebhook] = useState('')
  const [secret, setSecret] = useState('')
  const [failure, setFailure] = useState<string | null>(null)

  const taken = new Set(existing.map((workflow) => workflow.subject))
  const source = kind === 'app' ? apps : groups
  const targets = (
    kind === 'app'
      ? (apps.data ?? []).map((app) => ({ subject: appSubject(app), name: app.name }))
      : (groups.data ?? []).map((group) => ({ subject: `group:${group.id}`, name: group.name }))
  ).filter((target) => !taken.has(target.subject))
  const signsIn = kind === 'app' && subject !== '' && !subject.startsWith('app:')

  const change = (key: string, patch: Partial<Stage>) => setStages((current) => current.map((stage) => (stage.key === key ? { ...stage, ...patch } : stage)))

  const create = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiFetch('/api/admin/iga/workflows', { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success('결재선을 만들었어요. 이제 요청을 받아요.')
      onClose()
      await Promise.all([queryClient.invalidateQueries({ queryKey: ['admin', 'iga', 'workflows'] }), queryClient.invalidateQueries({ queryKey: ['iga', 'review-inbox'] })])
    },
    onError: (cause: unknown) => setFailure(refusalText(cause, '결재선을 만들지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareWorkflow({
      name,
      subject,
      hours,
      stages: stages.map((stage) => ({ key: stage.key, name: stage.name, users: stage.people.map((person) => person.id), groups: stage.groups, approvals: stage.approvals })),
      chatops,
      webhook,
      secret,
    })
    setFailure(prepared.error)
    if (prepared.error === null) create.mutate(prepared.body)
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>결재선 추가</DialogTitle>
        <DialogDescription>1단계부터 차례로 승인되고, 한 명이라도 거절하면 요청이 끝나요. 요청한 사람은 자기 요청을 결재할 수 없어요.</DialogDescription>
      </DialogHeader>
      <form id="iga-workflow" onSubmit={submit} noValidate>
        <FieldGroup>
          <Alert>
            <AlertDescription>만든 결재선은 고치거나 지울 수 없고, 요청 받기를 끌 수만 있어요. 같은 대상에 결재선을 다시 만들 수도 없으니 단계를 확인하고 추가하세요.</AlertDescription>
          </Alert>
          <Field>
            <FieldLabel htmlFor="iga-workflow-name">이름</FieldLabel>
            <Input id="iga-workflow-name" autoComplete="off" maxLength={120} placeholder="예: 재무 시스템 접근" value={name} onChange={(event) => setName(event.target.value)} />
            <FieldDescription>요청하는 사람과 결재하는 사람에게 이 이름으로 보여요.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="iga-workflow-kind">승인되면 열어 줄 것</FieldLabel>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Select
                value={kind}
                onValueChange={(value) => {
                  setKind(value as typeof kind)
                  setSubject('')
                }}
              >
                <SelectTrigger id="iga-workflow-kind" className="w-full sm:w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="app">앱</SelectItem>
                    <SelectItem value="group">그룹</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
              <Select key={kind} value={subject} onValueChange={setSubject}>
                <SelectTrigger aria-label={kind === 'app' ? '열어 줄 앱' : '열어 줄 그룹'} className="w-full sm:flex-1">
                  <SelectValue placeholder={source.isPending ? '불러오는 중…' : targets.length ? (kind === 'app' ? '앱 선택' : '그룹 선택') : '고를 수 있는 대상이 없어요'} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {targets.map((target) => (
                      <SelectItem key={target.subject} value={target.subject}>
                        {target.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
            {source.error ? <FieldError>목록을 불러오지 못했어요.</FieldError> : null}
            {kind === 'group' ? (
              <FieldDescription>승인된 사람은 정한 기간 동안 이 그룹이 여는 앱을 모두 쓸 수 있어요. 그룹 멤버 목록에는 들어가지 않아요.</FieldDescription>
            ) : signsIn ? (
              <FieldDescription>WorkPass로 로그인하는 앱이에요. 승인되면 앱에 로그인할 수 있지만 내 앱에는 나타나지 않아요. 내 앱에서도 열게 하려면 앱을 여는 그룹을 대상으로 고르세요.</FieldDescription>
            ) : null}
          </Field>
          <Field>
            <FieldLabel htmlFor="iga-workflow-hours">승인 뒤 사용 기간</FieldLabel>
            <div className="flex items-center gap-2">
              <Input id="iga-workflow-hours" type="number" inputMode="numeric" className="w-28" min={1} max={MAX_GRANT_HOURS} value={hours} onChange={(event) => setHours(event.target.value)} />
              <span className="text-sm text-ink-2">시간</span>
            </div>
            <FieldDescription>마지막 단계가 승인된 때부터 세요. 720시간(30일)까지 정할 수 있어요.</FieldDescription>
          </Field>

          {stages.map((stage, index) => (
            <FieldSet key={stage.key} className="border-t pt-5">
              <div className="flex items-center justify-between gap-2">
                <FieldLegend className="float-left mb-0">{index + 1}단계</FieldLegend>
                {stages.length > 1 ? (
                  <div className="flex items-center gap-1">
                    <Button type="button" variant="ghost" size="icon-sm" aria-label={`${index + 1}단계를 앞으로`} disabled={index === 0} onClick={() => setStages(moved(stages, index, index - 1))}>
                      <ArrowUpIcon />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`${index + 1}단계를 뒤로`}
                      disabled={index === stages.length - 1}
                      onClick={() => setStages(moved(stages, index, index + 1))}
                    >
                      <ArrowDownIcon />
                    </Button>
                    <Button type="button" variant="destructive-ghost" size="icon-sm" aria-label={`${index + 1}단계 빼기`} onClick={() => setStages(stages.filter((entry) => entry.key !== stage.key))}>
                      <Trash2Icon />
                    </Button>
                  </div>
                ) : null}
              </div>
              <Field>
                <FieldLabel htmlFor={`${stage.key}-name`}>단계 이름</FieldLabel>
                <Input id={`${stage.key}-name`} autoComplete="off" maxLength={120} placeholder={index === 0 ? '예: 팀장 승인' : '예: 보안 담당 승인'} value={stage.name} onChange={(event) => change(stage.key, { name: event.target.value })} />
              </Field>
              <PeopleField label="결재할 사람" value={stage.people} onChange={(people) => change(stage.key, { people })} />
              <GroupChecklist
                legend="결재할 그룹"
                description="고른 그룹의 멤버라면 누구나 결재할 수 있어요. 결재하는 때의 멤버를 기준으로 해요."
                value={stage.groups}
                onChange={(ids) => change(stage.key, { groups: ids })}
              />
              <Field>
                <FieldLabel htmlFor={`${stage.key}-approvals`}>필요한 승인 수</FieldLabel>
                <div className="flex items-center gap-2">
                  <Input
                    id={`${stage.key}-approvals`}
                    type="number"
                    inputMode="numeric"
                    className="w-28"
                    min={1}
                    max={100}
                    value={stage.approvals}
                    onChange={(event) => change(stage.key, { approvals: event.target.value })}
                  />
                  <span className="text-sm text-ink-2">명</span>
                </div>
              </Field>
            </FieldSet>
          ))}
          <div className="border-b pb-5">
            <Button type="button" variant="outline" size="sm" disabled={stages.length >= MAX_STAGES} onClick={() => setStages([...stages, newStage()])}>
              <PlusIcon data-icon="inline-start" />
              단계 추가
            </Button>
            {stages.length >= MAX_STAGES ? <FieldDescription className="mt-2">단계는 {MAX_STAGES}개까지 둘 수 있어요.</FieldDescription> : null}
          </div>

          <Field>
            <FieldLabel htmlFor="iga-workflow-chatops">메신저로 알리기 (ChatOps)</FieldLabel>
            <Select value={chatops} onValueChange={(value) => setChatops(value as WorkflowDraft['chatops'])}>
              <SelectTrigger id="iga-workflow-chatops" className="w-full sm:w-52">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="none">알리지 않음</SelectItem>
                  <SelectItem value="slack">Slack</SelectItem>
                  <SelectItem value="teams">Microsoft Teams</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
            <FieldDescription>단계가 시작될 때마다 채널에 알려요.</FieldDescription>
          </Field>
          {chatops !== 'none' ? (
            <>
              <Field>
                <FieldLabel htmlFor="iga-workflow-webhook">웹훅 주소</FieldLabel>
                <Input id="iga-workflow-webhook" type="url" autoComplete="off" spellCheck={false} placeholder="https://" value={webhook} onChange={(event) => setWebhook(event.target.value)} />
                <FieldDescription>메신저 안에서 바로 승인하려면, 누른 사람을 확인해 서명한 답을 WorkPass로 보내는 연동 서버의 주소를 넣으세요.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="iga-workflow-secret">서명 키</FieldLabel>
                <Input id="iga-workflow-secret" type="password" autoComplete="new-password" value={secret} onChange={(event) => setSecret(event.target.value)} />
                <FieldDescription>연동 서버와 함께 쓰는 32바이트 이상의 키예요. 저장한 뒤에는 다시 볼 수 없어요.</FieldDescription>
              </Field>
            </>
          ) : null}
          {failure ? <FieldError>{failure}</FieldError> : null}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>
          취소
        </Button>
        <Button type="submit" form="iga-workflow" disabled={create.isPending}>
          {create.isPending ? <Spinner data-icon="inline-start" /> : null}
          추가
        </Button>
      </DialogFooter>
    </>
  )
}
