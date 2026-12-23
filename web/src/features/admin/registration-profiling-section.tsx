import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ArrowDownIcon, ArrowUpIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldTitle } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { MAX_FIELDS, moved, prepareDomains, prepareField, type RegistrationConfig, type RegistrationField } from '@/lib/registration'
import { useGroupNames } from './governance-data'
import { GroupChecklist } from './people'
import { ProfilePromptsSection } from './profile-prompts-section'
import { RegistrationRequests } from './registration-requests'

const configKey = ['admin', 'registration-config'] as const
const configPath = '/api/admin/registration/config'

/** People making their own account, and what they are asked then and later. */
export function RegistrationProfilingSection() {
  return (
    <>
      <RegistrationSettings />
      <RegistrationRequests />
      <ProfilePromptsSection />
    </>
  )
}

function useSaveConfig() {
  const queryClient = useQueryClient()
  return useMutation({
    // The server takes the whole configuration, so a change is laid over the newest one known here.
    mutationFn: async (patch: Partial<RegistrationConfig>) => {
      const next = { ...queryClient.getQueryData<RegistrationConfig>(configKey)!, ...patch }
      await apiFetch(configPath, { method: 'PUT', body: JSON.stringify(next) })
      return next
    },
    onSuccess: (next) => {
      queryClient.setQueryData(configKey, next)
      void queryClient.invalidateQueries({ queryKey: ['registration', 'config'] })
    },
  })
}

function Row({ title, description, children }: { title: string; description: ReactNode; children: ReactNode }) {
  return (
    <Field className="gap-3 px-4 py-3">
      <FieldContent>
        <FieldTitle>{title}</FieldTitle>
        <FieldDescription>{description}</FieldDescription>
      </FieldContent>
      {children}
    </Field>
  )
}

function RegistrationSettings() {
  const { data: config, isPending, error } = useQuery({ queryKey: configKey, queryFn: () => apiFetch<RegistrationConfig>(configPath) })
  const delivery = useQuery({
    queryKey: ['admin', 'delivery'],
    queryFn: () => apiFetch<{ email: { available: boolean } }>('/api/admin/delivery'),
  })
  const save = useSaveConfig()

  const turn = (patch: Partial<RegistrationConfig>, done: string) =>
    save.mutate(patch, {
      onSuccess: () => toast.success(done),
      onError: (cause) => toast.error(koreanText(cause, '저장하지 못했어요.')),
    })
  const noMail = delivery.data?.email.available === false
  const open = config?.enabled && !config.requireAdminApproval

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">계정 만들기</h2>
        <p className="text-[13px] text-ink-2">초대하지 않은 사람이 직접 계정을 만들 수 있게 할지 정해요.</p>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>계정 만들기 설정을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-64 rounded-lg" />
      ) : (
        <>
          {open && noMail ? (
            <Alert variant="warning">
              <AlertDescription>
                <span>
                  메일을 보낼 수 없어서, 가입한 사람이 비밀번호 설정 링크를 받지 못해요. <Link to="/admin/delivery">메시지 발송</Link>에서 메일을 설정하거나 관리자 승인을 켜세요.
                </span>
              </AlertDescription>
            </Alert>
          ) : open && config.allowedEmailDomains.length === 0 ? (
            <Alert variant="warning">
              <AlertDescription>지금은 메일 주소만 있으면 누구나 계정을 만들 수 있어요. 관리자 승인을 켜거나 메일 도메인을 정하는 편이 안전해요.</AlertDescription>
            </Alert>
          ) : null}
          <div className="flex flex-col divide-y rounded-lg border">
            <SwitchRow
              id="registration-enabled"
              title="계정 만들기 받기"
              description="켜면 로그인 화면에 ‘계정 만들기’가 나타나요. 끄면 신청할 수 없고, 이미 들어온 신청은 남아 있어요."
              checked={config.enabled}
              disabled={save.isPending}
              onChange={(enabled) => turn({ enabled }, enabled ? '이제 계정을 만들 수 있어요.' : '계정 만들기를 껐어요.')}
            />
            <SwitchRow
              id="registration-approval"
              title="관리자 승인 받기"
              description="켜면 관리자가 승인한 뒤에 계정이 생겨요. 끄면 신청하자마자 계정이 생기고, 비밀번호 설정 링크가 메일로 가요."
              checked={config.requireAdminApproval}
              disabled={save.isPending}
              onChange={(requireAdminApproval) => turn({ requireAdminApproval }, requireAdminApproval ? '이제 승인한 뒤에 계정이 생겨요.' : '이제 승인 없이 계정이 생겨요.')}
            />
            <DomainsRow key={config.allowedEmailDomains.join()} domains={config.allowedEmailDomains} />
            <GroupsRow value={config.defaultGroupIds} />
            <FieldsRow fields={config.fields} />
          </div>
        </>
      )}
    </section>
  )
}

function SwitchRow({
  id,
  title,
  description,
  checked,
  disabled,
  onChange,
}: {
  id: string
  title: string
  description: string
  checked: boolean
  disabled: boolean
  onChange: (checked: boolean) => void
}) {
  return (
    <Field orientation="horizontal" className="items-center! gap-4 px-4 py-3">
      <FieldContent>
        <FieldLabel htmlFor={id} className="text-sm">
          {title}
        </FieldLabel>
        <FieldDescription>{description}</FieldDescription>
      </FieldContent>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </Field>
  )
}

function DomainsRow({ domains }: { domains: string[] }) {
  const stored = domains.join(', ')
  const [draft, setDraft] = useState(stored)
  const [error, setError] = useState<string | null>(null)
  const save = useSaveConfig()

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareDomains(draft)
    setError(prepared.error)
    if (prepared.error !== null) return
    save.mutate(
      { allowedEmailDomains: prepared.body },
      {
        onSuccess: () => toast.success(prepared.body.length ? '메일 도메인을 저장했어요.' : '이제 모든 메일 주소를 받아요.'),
        onError: (cause) => setError(koreanText(cause, '저장하지 못했어요.')),
      },
    )
  }

  return (
    <form onSubmit={submit} noValidate>
      <Field data-invalid={error ? true : undefined} className="gap-3 px-4 py-3">
        <FieldContent>
          <FieldLabel htmlFor="registration-domains" className="text-sm">
            받을 메일 도메인
          </FieldLabel>
          <FieldDescription>이 도메인의 메일 주소로만 신청할 수 있어요. 여러 개는 쉼표로 나누고, 비워 두면 모든 주소를 받아요.</FieldDescription>
        </FieldContent>
        <div className="flex items-center gap-2">
          <Input
            id="registration-domains"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="example.com, example.co.kr"
            aria-invalid={error ? true : undefined}
            value={draft}
            disabled={save.isPending}
            onChange={(event) => setDraft(event.target.value)}
          />
          <Button type="submit" className="shrink-0" disabled={draft.trim() === stored || save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </div>
        {error ? <FieldError>{error}</FieldError> : null}
      </Field>
    </form>
  )
}

function GroupsRow({ value }: { value: string[] }) {
  const names = useGroupNames()
  const [open, setOpen] = useState(false)
  return (
    <Row title="기본 그룹" description="새 계정이 바로 들어가는 그룹이에요. 이 그룹이 여는 앱을 처음부터 쓸 수 있어요. 이미 있는 계정에는 영향이 없어요.">
      <div className="flex flex-wrap items-center gap-1.5">
        {value.length ? (
          value.map((id) => (
            <Badge key={id} variant="secondary">
              {names.get(id) ?? '삭제된 그룹'}
            </Badge>
          ))
        ) : (
          <span className="text-[13px] text-ink-3">정한 그룹이 없어요.</span>
        )}
        <Button variant="outline" size="sm" className="ml-auto" aria-label="기본 그룹 고르기" onClick={() => setOpen(true)}>
          고르기
        </Button>
      </div>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">{open ? <GroupsForm value={value} known={names} onClose={() => setOpen(false)} /> : null}</DialogContent>
      </Dialog>
    </Row>
  )
}

function GroupsForm({ value, known, onClose }: { value: string[]; known: ReadonlyMap<string, string>; onClose: () => void }) {
  const save = useSaveConfig()
  // A group deleted since has no checkbox to clear it with, so it goes with the next save.
  const [groups, setGroups] = useState(() => value.filter((id) => known.size === 0 || known.has(id)))
  return (
    <>
      <DialogHeader>
        <DialogTitle>기본 그룹 고르기</DialogTitle>
        <DialogDescription>앞으로 만들어지는 계정이 고른 그룹에 모두 들어가요.</DialogDescription>
      </DialogHeader>
      <GroupChecklist legend="그룹" value={groups} onChange={setGroups} />
      {save.error ? <FieldError>{koreanText(save.error, '저장하지 못했어요.')}</FieldError> : null}
      <DialogFooter>
        <Button variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button
          disabled={save.isPending}
          onClick={() =>
            save.mutate(
              { defaultGroupIds: groups },
              {
                onSuccess: () => {
                  toast.success('기본 그룹을 저장했어요.')
                  onClose()
                },
              },
            )
          }
        >
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
    </>
  )
}

function FieldsRow({ fields }: { fields: RegistrationField[] }) {
  const save = useSaveConfig()
  // The question being changed; -1 for a new one.
  const [editing, setEditing] = useState<number | null>(null)
  const store = (next: RegistrationField[], done?: string) =>
    save.mutate(
      { fields: next },
      {
        onSuccess: () => done && toast.success(done),
        onError: (cause) => toast.error(koreanText(cause, '저장하지 못했어요.')),
      },
    )
  return (
    <Row title="더 물어볼 것" description="이름과 이메일 말고 계정을 만들 때 더 물어볼 질문이에요. 답은 사용자의 속성에 저장돼요.">
      {fields.length ? (
        <ul className="flex flex-col divide-y rounded-md border">
          {fields.map((field, index) => (
            <li key={field.key} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 pr-2 pl-3.5">
              <div className="flex min-w-0 flex-[1_1_140px] flex-col">
                <span className="flex items-center gap-2 text-sm font-medium text-ink">
                  <span className="truncate">{field.label}</span>
                  {field.required ? <Badge variant="outline">필수</Badge> : null}
                </span>
                <span className="truncate font-mono text-xs text-ink-3">{field.key}</span>
              </div>
              <div className="ml-auto flex items-center gap-1">
                <MoveButtons label={field.label} index={index} count={fields.length} disabled={save.isPending} onMove={(to) => store(moved(fields, index, to))} />
                <Button variant="outline" size="sm" aria-label={`${field.label} 편집`} onClick={() => setEditing(index)}>
                  편집
                </Button>
                <ConfirmAction
                  title="이 질문을 삭제할까요?"
                  description="앞으로는 묻지 않아요. 이미 받은 답은 사용자의 속성에 그대로 남아요."
                  details={[{ label: '질문', value: field.label }]}
                  confirmLabel="삭제"
                  onConfirm={() => store(fields.filter((_, i) => i !== index), '질문을 삭제했어요.')}
                >
                  <Button variant="destructive-ghost" size="icon-sm" aria-label={`${field.label} 삭제`} disabled={save.isPending}>
                    <Trash2Icon />
                  </Button>
                </ConfirmAction>
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      <div>
        <Button variant="outline" size="sm" disabled={fields.length >= MAX_FIELDS} onClick={() => setEditing(-1)}>
          <PlusIcon data-icon="inline-start" />
          질문 추가
        </Button>
      </div>
      <Dialog open={editing !== null} onOpenChange={(next) => !next && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          {editing !== null ? <FieldForm key={editing} fields={fields} index={editing < 0 ? null : editing} onClose={() => setEditing(null)} /> : null}
        </DialogContent>
      </Dialog>
    </Row>
  )
}

export function MoveButtons({ label, index, count, disabled, onMove }: { label: string; index: number; count: number; disabled: boolean; onMove: (to: number) => void }) {
  if (count < 2) return null
  return (
    <>
      <Button variant="ghost" size="icon-sm" aria-label={`${label} 위로`} disabled={disabled || index === 0} onClick={() => onMove(index - 1)}>
        <ArrowUpIcon />
      </Button>
      <Button variant="ghost" size="icon-sm" aria-label={`${label} 아래로`} disabled={disabled || index === count - 1} onClick={() => onMove(index + 1)}>
        <ArrowDownIcon />
      </Button>
    </>
  )
}

function FieldForm({ fields, index, onClose }: { fields: RegistrationField[]; index: number | null; onClose: () => void }) {
  const source = index === null ? null : fields[index]
  const save = useSaveConfig()
  const [label, setLabel] = useState(source?.label ?? '')
  const [key, setKey] = useState(source?.key ?? '')
  const [placeholder, setPlaceholder] = useState(source?.placeholder ?? '')
  const [required, setRequired] = useState(source?.required ?? false)
  const [failure, setFailure] = useState<string | null>(null)

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareField({ key, label, placeholder, required }, fields, index)
    setFailure(prepared.error)
    if (prepared.error !== null) return
    save.mutate(
      { fields: prepared.body },
      {
        onSuccess: () => {
          toast.success(source ? '질문을 저장했어요.' : '질문을 추가했어요.')
          onClose()
        },
        onError: (cause) => setFailure(koreanText(cause, '저장하지 못했어요.')),
      },
    )
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{source ? '질문 편집' : '질문 추가'}</DialogTitle>
        <DialogDescription>계정을 만드는 화면에 나타나는 질문이에요.</DialogDescription>
      </DialogHeader>
      <form id="registration-field" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="registration-field-label">질문</FieldLabel>
            <Input id="registration-field-label" autoComplete="off" maxLength={128} placeholder="예: 부서" value={label} onChange={(event) => setLabel(event.target.value)} />
          </Field>
          <AttributeKeyField id="registration-field-key" value={key} onChange={setKey} />
          <Field>
            <FieldLabel htmlFor="registration-field-placeholder">입력 예시 (선택)</FieldLabel>
            <Input id="registration-field-placeholder" autoComplete="off" maxLength={256} placeholder="예: 디자인팀" value={placeholder} onChange={(event) => setPlaceholder(event.target.value)} />
            <FieldDescription>빈 칸에 흐리게 보여요.</FieldDescription>
          </Field>
          <RequiredField id="registration-field-required" description="켜면 답하지 않고는 신청할 수 없어요." checked={required} onChange={setRequired} />
          {failure ? <FieldError>{failure}</FieldError> : null}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button type="submit" form="registration-field" disabled={save.isPending}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          {source ? '저장' : '추가'}
        </Button>
      </DialogFooter>
    </>
  )
}

export function AttributeKeyField({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>답을 저장할 속성</FieldLabel>
      <Input id={id} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} className="font-mono" placeholder="department" value={value} onChange={(event) => onChange(event.target.value)} />
      <FieldDescription>사용자의 속성 이름이에요. 영문, 숫자, _ . : - 만 쓸 수 있어요. 앱에 보낼 정보나 그룹 규칙에서 이 이름으로 답을 찾아요.</FieldDescription>
    </Field>
  )
}

export function RequiredField({ id, description, checked, onChange }: { id: string; description: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <Field orientation="horizontal">
      <FieldContent>
        <FieldLabel htmlFor={id}>꼭 답하게 하기</FieldLabel>
        <FieldDescription>{description}</FieldDescription>
      </FieldContent>
      <Switch id={id} checked={checked} onCheckedChange={onChange} />
    </Field>
  )
}
