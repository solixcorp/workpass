import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { SettingSection } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { MAX_OPTIONS, moved, preparePrompt, promptBody, type ProfilePrompt, type PromptBody, type PromptDraft } from '@/lib/registration'
import { namesOf, useGroupNames } from '../governance-data'
import { UriListField } from '../integration/parts'
import { GroupChecklist } from '../people'
import { AttributeKeyField, QuestionList, RequiredField } from './question-list'

const promptsKey = ['admin', 'registration-prompts'] as const
const promptsPath = '/api/admin/progressive-profiling'
const put = (id: string, body: PromptBody) => apiFetch(`${promptsPath}/${id}`, { method: 'PUT', body: JSON.stringify(body) })

/** Questions people get after signing in, until their profile has the answer. */
export function ProfilePrompts() {
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: promptsKey,
    queryFn: async () => (await apiFetch<{ prompts: ProfilePrompt[] }>(promptsPath)).prompts,
  })
  const groups = useGroupNames()
  const [editing, setEditing] = useState<{ prompt: ProfilePrompt | null } | null>(null)
  const [doomed, setDoomed] = useState<ProfilePrompt | null>(null)
  const [deleting, setDeleting] = useState(false)
  const prompts = query.data ?? []
  const refresh = () => queryClient.invalidateQueries({ queryKey: promptsKey })

  const toggle = useMutation({
    mutationFn: ({ prompt, enabled }: { prompt: ProfilePrompt; enabled: boolean }) => put(prompt.id, { ...promptBody(prompt), enabled }),
    onError: (cause: unknown) => toast.error(koreanText(cause, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const reorder = useMutation({
    mutationFn: async (next: ProfilePrompt[]) => {
      for (const [position, prompt] of next.entries()) if (prompt.position !== position) await put(prompt.id, { ...promptBody(prompt), position })
    },
    onError: (cause: unknown) => toast.error(koreanText(cause, '순서를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`${promptsPath}/${id}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('질문을 삭제했어요.'),
    onError: (cause: unknown) => toast.error(koreanText(cause, '질문을 삭제하지 못했어요.')),
    onSettled: () => {
      setDeleting(false)
      return refresh()
    },
  })
  const busy = toggle.isPending || reorder.isPending || remove.isPending

  const about = (prompt: ProfilePrompt) =>
    [
      prompt.targetGroupIds.length ? `${namesOf(prompt.targetGroupIds.map((id) => groups.get(id) ?? '삭제된 그룹'))}에게` : null,
      prompt.minLoginCount > 1 ? `로그인이 ${prompt.minLoginCount}개 이상일 때` : null,
      `${prompt.attributeKey} 속성에 저장`,
    ]
      .filter(Boolean)
      .join(' · ')

  return (
    <SettingSection
      title="로그인한 뒤에 물어볼 것"
      description={query.data?.length === 0 ? '프로필에 비어 있는 정보를 로그인한 사람에게 물어볼 수 있어요.' : '프로필에 답이 없는 사람에게만 물어봐요.'}
      action={
        <Button variant="outline" size="sm" className="max-sm:min-h-10" aria-label="로그인한 뒤에 물어볼 질문 추가" onClick={() => setEditing({ prompt: null })}>
          <PlusIcon data-icon="inline-start" />
          질문 추가
        </Button>
      }
    >
      {query.error ? (
        <Alert variant="destructive">
          <AlertDescription>질문을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : query.isPending ? (
        <Skeleton className="h-14 rounded-lg" />
      ) : prompts.length ? (
        <div className="overflow-hidden rounded-lg border">
          <QuestionList
            questions={prompts.map((prompt) => ({ id: prompt.id, label: prompt.label, required: prompt.required, enabled: toggle.isPending && toggle.variables.prompt.id === prompt.id ? toggle.variables.enabled : prompt.enabled, about: about(prompt) }))}
            busy={busy}
            onOpen={(index) => setEditing({ prompt: prompts[index] ?? null })}
            onMove={(from, to) => reorder.mutate(moved(prompts, from, to))}
            onToggle={(index, enabled) => prompts[index] && toggle.mutate({ prompt: prompts[index], enabled })}
            onDelete={(index) => {
              setDoomed(prompts[index] ?? null)
              setDeleting(true)
            }}
          />
        </div>
      ) : null}
      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        <DialogContent className="sm:max-w-lg">
          {editing ? <PromptForm key={editing.prompt?.id ?? 'new'} source={editing.prompt} prompts={prompts} onClose={() => setEditing(null)} /> : null}
        </DialogContent>
      </Dialog>
      <ConfirmDialog
        open={deleting}
        title="이 질문을 삭제할까요?"
        description="앞으로는 묻지 않아요. 이미 받은 답은 사용자의 속성에 그대로 남아요."
        details={doomed ? [{ label: '질문', value: doomed.label }] : undefined}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => doomed && remove.mutate(doomed.id)}
        onCancel={() => setDeleting(false)}
      />
    </SettingSection>
  )
}

function PromptForm({ source, prompts, onClose }: { source: ProfilePrompt | null; prompts: ProfilePrompt[]; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<PromptDraft>(() =>
    source
      ? { ...promptBody(source), minLoginCount: String(source.minLoginCount) }
      : {
          attributeKey: '',
          label: '',
          description: '',
          fieldType: 'text',
          options: [],
          minLoginCount: '1',
          targetGroupIds: [],
          required: false,
          position: Math.max(-1, ...prompts.map((prompt) => prompt.position)) + 1,
          enabled: true,
        },
  )
  const [failure, setFailure] = useState<string | null>(null)
  const set = (patch: Partial<PromptDraft>) => setDraft((current) => ({ ...current, ...patch }))

  const save = useMutation({
    mutationFn: (body: PromptBody) => (source ? put(source.id, body) : apiFetch(promptsPath, { method: 'POST', body: JSON.stringify(body) })),
    onSuccess: async () => {
      toast.success(source ? '질문을 저장했어요.' : '질문을 추가했어요.')
      onClose()
      await queryClient.invalidateQueries({ queryKey: promptsKey })
    },
    onError: (cause: unknown) => setFailure(koreanText(cause, '질문을 저장하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = preparePrompt(draft, prompts.filter((prompt) => prompt.id !== source?.id))
    setFailure(prepared.error)
    if (prepared.error === null) save.mutate(prepared.body)
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{source ? '질문 바꾸기' : '질문 추가'}</DialogTitle>
        <DialogDescription>로그인한 뒤에 뜨는 창에서 물어봐요. 답을 저장한 사람에게는 다시 묻지 않아요.</DialogDescription>
      </DialogHeader>
      <form id="profile-prompt" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="prompt-label">질문</FieldLabel>
            <Input id="prompt-label" autoComplete="off" maxLength={128} placeholder="예: 근무지" value={draft.label} onChange={(event) => set({ label: event.target.value })} />
          </Field>
          <Field>
            <FieldLabel htmlFor="prompt-description">설명 (선택)</FieldLabel>
            <Input id="prompt-description" autoComplete="off" maxLength={512} placeholder="예: 우편물을 보낼 때 써요." value={draft.description} onChange={(event) => set({ description: event.target.value })} />
            <FieldDescription>왜 묻는지 적어 두면 답하기 쉬워요.</FieldDescription>
          </Field>
          <AttributeKeyField id="prompt-key" value={draft.attributeKey} onChange={(attributeKey) => set({ attributeKey })} />
          <Field>
            <FieldLabel htmlFor="prompt-type">답하는 방법</FieldLabel>
            <Select value={draft.fieldType} onValueChange={(value) => set({ fieldType: value as PromptDraft['fieldType'] })}>
              <SelectTrigger id="prompt-type" className="w-full sm:w-52">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="text">직접 입력</SelectItem>
                  <SelectItem value="select">목록에서 고르기</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </Field>
          {draft.fieldType === 'select' ? (
            <Field>
              <FieldLabel asChild>
                <span>고를 수 있는 답</span>
              </FieldLabel>
              <UriListField label="답" values={draft.options} max={MAX_OPTIONS} placeholder="예: 서울" addLabel="답 추가" onChange={(options) => set({ options })} />
            </Field>
          ) : null}
          <GroupChecklist legend="물어볼 그룹 (선택)" description="고르지 않으면 모든 사용자에게 물어봐요." value={draft.targetGroupIds} onChange={(targetGroupIds) => set({ targetGroupIds })} />
          <Field>
            <FieldLabel htmlFor="prompt-count">묻기 시작할 로그인 수</FieldLabel>
            <div className="flex items-center gap-2">
              <Input id="prompt-count" type="number" inputMode="numeric" className="w-28" min={1} max={10000} value={draft.minLoginCount} onChange={(event) => set({ minLoginCount: event.target.value })} />
              <span className="text-sm text-ink-2">개</span>
            </div>
            <FieldDescription>1이면 첫 로그인부터 물어봐요. 지금 유지되고 있는 로그인만 세요.</FieldDescription>
          </Field>
          <RequiredField id="prompt-required" description="답하기 전에는 창을 닫을 수 없어요." checked={draft.required} onChange={(required) => set({ required })} />
          {failure ? <FieldError>{failure}</FieldError> : null}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button type="submit" form="profile-prompt" disabled={save.isPending}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          {source ? '저장' : '추가'}
        </Button>
      </DialogFooter>
    </>
  )
}
