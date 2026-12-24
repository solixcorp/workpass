import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { SettingCard, SettingRow, SettingSection, SwitchRow, TypedField } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { undoAction } from '@/lib/admin-settings'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { MAX_FIELDS, moved, prepareDomains, prepareField, type RegistrationConfig, type RegistrationField } from '@/lib/registration'
import { namesOf, useGroupNames } from '../governance-data'
import { GroupChecklist } from '../people'
import { RegistrationRequests } from '../registration-requests'
import { ProfilePrompts } from './profile-prompts'
import { AttributeKeyField, QuestionList, RequiredField } from './question-list'
import { useDeliveryState } from './use-settings'

const configKey = ['admin', 'registration-config'] as const
const configPath = '/api/admin/registration/config'

/** People making their own account, and what they are asked then and later. */
export function AccountsSection() {
  return (
    <>
      <Registration />
      <RegistrationRequests />
      <ProfilePrompts />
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
    // One change at a time: two at once would each carry the other's old value.
    scope: { id: 'registration-config' },
    onSuccess: (next) => {
      queryClient.setQueryData(configKey, next)
      void queryClient.invalidateQueries({ queryKey: ['registration', 'config'] })
    },
  })
}

const NOT_SAVED = '저장하지 못했어요. 잠시 후 다시 시도하세요.'

function Registration() {
  const { data: config, isPending } = useQuery({ queryKey: configKey, queryFn: () => apiFetch<RegistrationConfig>(configPath) })
  return (
    <SettingSection title="계정 만들기">
      {config ? (
        <RegistrationSettings config={config} />
      ) : isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : (
        <Alert variant="destructive">
          <AlertDescription>계정 만들기 설정을 불러오지 못했어요.</AlertDescription>
        </Alert>
      )}
    </SettingSection>
  )
}

function RegistrationSettings({ config }: { config: RegistrationConfig }) {
  const delivery = useDeliveryState()
  const enabled = useSwitch('enabled', config)
  const approval = useSwitch('requireAdminApproval', config)
  const [asking, setAsking] = useState(false)
  const unguarded = !config.requireAdminApproval && config.allowedEmailDomains.length === 0
  const noMail = delivery?.email === false

  return (
    <>
      <SettingCard>
        <SwitchRow
          id="registration-enabled"
          title="누구나 계정을 신청할 수 있게 하기"
          description="로그인 화면에 ‘계정 만들기’가 나타나요."
          {...enabled.row}
          onChange={(on) => (on && unguarded ? setAsking(true) : enabled.turn(on, on ? '로그인 화면에서 계정을 만들 수 있어요.' : '계정 만들기를 껐어요.'))}
        />
        {config.enabled ? (
          <>
            <SwitchRow
              id="registration-approval"
              title="관리자 승인 받기"
              description={config.requireAdminApproval ? '승인하기 전에는 계정이 생기지 않아요.' : '지금은 신청하자마자 계정이 생기고, 비밀번호 설정 링크가 메일로 가요.'}
              note={
                config.requireAdminApproval ? null : noMail ? (
                  <>
                    <span className="text-warn-text">메일을 보낼 수 없어서 링크를 받지 못해요.</span>{' '}
                    <Link to="/admin/delivery" search={{ setup: 'email' }}>
                      메일 발송 설정
                    </Link>
                  </>
                ) : unguarded ? (
                  <span className="text-warn-text">메일 주소만 있으면 누구나 계정을 만들 수 있어요. 승인을 켜거나 메일 도메인을 정해 주세요.</span>
                ) : null
              }
              {...approval.row}
              onChange={(on) => approval.turn(on, on ? '이제 승인한 뒤에 계정이 생겨요.' : '이제 승인 없이 계정이 생겨요.')}
            />
            <Domains domains={config.allowedEmailDomains} />
            <DefaultGroups value={config.defaultGroupIds} />
            <Fields fields={config.fields} />
          </>
        ) : null}
      </SettingCard>
      <ConfirmDialog
        open={asking}
        title="누구나 계정을 만들 수 있게 할까요?"
        description="관리자 승인도 메일 도메인 제한도 없어서, 메일 주소만 있으면 회사 밖 사람도 계정을 만들 수 있어요. 켠 다음 바로 아래에서 제한할 수 있어요."
        confirmLabel="켜기"
        pending={false}
        onConfirm={() => {
          setAsking(false)
          enabled.turn(true, '로그인 화면에서 계정을 만들 수 있어요.')
        }}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}

/** One of the configuration's switches: shows the new value while it is saved and goes back when it was refused. */
function useSwitch(key: 'enabled' | 'requireAdminApproval', config: RegistrationConfig) {
  const save = useSaveConfig()
  function turn(on: boolean, done: string, undo = true) {
    save.mutate(
      { [key]: on },
      {
        onSuccess: () => toast.success(done, { id: `registration-${key}`, action: undo ? undoAction(() => turn(!on, '되돌렸어요.', false)) : undefined }),
        onError: (cause) => !undo && toast.error(koreanText(cause, '되돌리지 못했어요.'), { id: `registration-${key}` }),
      },
    )
  }
  return {
    turn,
    row: {
      checked: save.isPending ? Boolean(save.variables[key]) : config[key],
      saving: save.isPending,
      error: save.error && !save.isPending ? koreanText(save.error, NOT_SAVED) : null,
    },
  }
}

function Domains({ domains }: { domains: string[] }) {
  const stored = domains.join(', ')
  const [error, setError] = useState<string | null>(null)
  const save = useSaveConfig()

  function submit(typed: string) {
    const prepared = prepareDomains(typed)
    setError(prepared.error)
    if (prepared.error !== null) return
    save.mutate(
      { allowedEmailDomains: prepared.body },
      {
        onSuccess: () => toast.success(prepared.body.length ? '메일 도메인을 저장했어요.' : '이제 모든 메일 주소를 받아요.'),
        onError: (cause) => setError(koreanText(cause, NOT_SAVED)),
      },
    )
  }

  return (
    <div className="[&>div]:grid-cols-1!">
      <SettingRow id="registration-domains" title="받을 메일 도메인" description="여러 개는 쉼표로 나눠요. 비워 두면 모든 주소를 받아요." error={error} stacked>
        <TypedField
          key={stored}
          id="registration-domains"
          value={stored}
          described
          placeholder="example.com, example.co.kr"
          saving={save.isPending}
          error={error}
          onSave={submit}
          onDraft={() => setError(null)}
        />
      </SettingRow>
    </div>
  )
}

function DefaultGroups({ value }: { value: string[] }) {
  const names = useGroupNames()
  const [open, setOpen] = useState(false)
  return (
    <>
      <SettingRow title="기본 그룹" description={value.length ? `새 계정은 ${namesOf(value.map((id) => names.get(id) ?? '삭제된 그룹'))}에 들어가요.` : '새 계정을 바로 넣을 그룹이에요. 아직 없어요.'}>
        <Button variant="outline" size="sm" className="max-sm:min-h-10" aria-label="기본 그룹 고르기" onClick={() => setOpen(true)}>
          {value.length ? '바꾸기' : '고르기'}
        </Button>
      </SettingRow>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">{open ? <GroupsForm value={value} known={names} onClose={() => setOpen(false)} /> : null}</DialogContent>
      </Dialog>
    </>
  )
}

function GroupsForm({ value, known, onClose }: { value: string[]; known: ReadonlyMap<string, string>; onClose: () => void }) {
  const save = useSaveConfig()
  // A group deleted since has no checkbox to clear it with, so it goes with the next save.
  const [groups, setGroups] = useState(() => value.filter((id) => known.size === 0 || known.has(id)))
  return (
    <>
      <DialogHeader>
        <DialogTitle>기본 그룹</DialogTitle>
        <DialogDescription>새 계정은 고른 그룹의 앱을 처음부터 쓸 수 있어요. 이미 있는 계정은 그대로예요.</DialogDescription>
      </DialogHeader>
      <GroupChecklist legend="그룹" value={groups} onChange={setGroups} />
      {save.error ? <FieldError>{koreanText(save.error, NOT_SAVED)}</FieldError> : null}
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

function Fields({ fields }: { fields: RegistrationField[] }) {
  const save = useSaveConfig()
  // The question being changed; -1 for a new one.
  const [editing, setEditing] = useState<number | null>(null)
  const [doomed, setDoomed] = useState<RegistrationField | null>(null)
  const [deleting, setDeleting] = useState(false)
  const store = (next: RegistrationField[], done?: string) =>
    save.mutate(
      { fields: next },
      {
        onSuccess: () => done && toast.success(done),
        onError: (cause) => toast.error(koreanText(cause, NOT_SAVED)),
      },
    )
  return (
    <div className="flex flex-col divide-y">
      <SettingRow title="신청할 때 더 물어볼 것" description="이름과 이메일은 언제나 물어봐요.">
        <Button variant="outline" size="sm" className="max-sm:min-h-10" disabled={fields.length >= MAX_FIELDS} onClick={() => setEditing(-1)}>
          <PlusIcon data-icon="inline-start" />
          질문 추가
        </Button>
      </SettingRow>
      {fields.length ? (
        <QuestionList
          questions={fields.map((field) => ({ id: field.key, label: field.label, required: field.required, about: `${field.key} 속성에 저장` }))}
          busy={save.isPending}
          onOpen={setEditing}
          onMove={(from, to) => store(moved(fields, from, to))}
          onDelete={(index) => {
            setDoomed(fields[index] ?? null)
            setDeleting(true)
          }}
        />
      ) : null}
      <Dialog open={editing !== null} onOpenChange={(next) => !next && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          {editing !== null ? <FieldForm key={editing} fields={fields} index={editing < 0 ? null : editing} onClose={() => setEditing(null)} /> : null}
        </DialogContent>
      </Dialog>
      <ConfirmDialog
        open={deleting}
        title="이 질문을 삭제할까요?"
        description="앞으로는 묻지 않아요. 이미 받은 답은 사용자의 속성에 그대로 남아요."
        details={doomed ? [{ label: '질문', value: doomed.label }] : undefined}
        confirmLabel="삭제"
        pending={false}
        onConfirm={() => {
          setDeleting(false)
          if (doomed) store(fields.filter((field) => field.key !== doomed.key), '질문을 삭제했어요.')
        }}
        onCancel={() => setDeleting(false)}
      />
    </div>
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
        onError: (cause) => setFailure(koreanText(cause, NOT_SAVED)),
      },
    )
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{source ? '질문 바꾸기' : '질문 추가'}</DialogTitle>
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
          <RequiredField id="registration-field-required" description="답하지 않고는 신청할 수 없어요." checked={required} onChange={setRequired} />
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
