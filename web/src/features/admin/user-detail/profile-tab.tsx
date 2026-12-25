import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { cn } from 'cn'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ProfilePictureActions } from '@/components/profile-picture-editor'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch, ApiError } from '@/lib/api'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { AttributesDialog } from '../attributes-dialog'
import { Fact, Facts, Failed, Loading, Nothing, Section, useUserData } from './shared'

type Profile = {
  login: string
  name: string
  email: string
  phoneNumber: string | null
  phoneVerified: boolean
  /** The administrator's own account: its number is verified with a code, in 내 정보. */
  self: boolean
  telegramUsername: string | null
  picture?: string | null
  fields: Record<string, string>
  schema: Array<{ key: string; label: string; group: 'identity' | 'work' | 'contact' | 'locale' }>
}

type FailedField = 'username' | 'email' | 'name' | 'phoneNumber' | 'telegramUsername'

const REASON_FIELD: Record<string, FailedField> = {
  invalid_email: 'email',
  email_conflict: 'email',
  invalid_username: 'username',
  username_conflict: 'username',
  phone_conflict: 'phoneNumber',
}

/**
 * The field a refusal is about. Email, login name and phone come with a `reason`; the other 400s name no field, so
 * the message is matched to the one it opens with. Anything else (`stale`) stays form-level.
 */
function failedField(error: ApiError): FailedField | null {
  const reason = (error.body as { reason?: unknown } | null)?.reason
  if (typeof reason === 'string') return REASON_FIELD[reason] ?? null
  if (error.status === 409) return 'phoneNumber'
  if (error.message.startsWith('이름은')) return 'name'
  if (error.message.startsWith('휴대폰 번호')) return 'phoneNumber'
  if (error.message.startsWith('텔레그램 사용자 이름')) return 'telegramUsername'
  return null
}

const GROUPS: Array<{ key: Profile['schema'][number]['group']; title: string }> = [
  { key: 'identity', title: '이름과 호칭' },
  { key: 'work', title: '업무' },
  { key: 'contact', title: '연락처와 주소' },
  { key: 'locale', title: '언어와 시간대' },
]

const FIELD_ID: Record<FailedField, string> = { username: 'profile-login', email: 'profile-email', name: 'profile-name', phoneNumber: 'profile-phone', telegramUsername: 'profile-telegram' }

/** Only the full administrator sets the attributes, the email and the login name. `onDirty` tells the page about edits that are not saved yet, so it can keep them while another tab is looked at. */
export function ProfileTab({ id, email, canEdit, superAdmin, onDirty }: { id: string; email: string; canEdit: boolean; superAdmin: boolean; onDirty: (dirty: boolean) => void }) {
  const query = useUserData<Profile>(id, 'profile')
  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="프로필" />
  // The picture changes through its own requests, so it stays out of the key: a new picture must not reset unsaved edits below.
  return (
    <div className="flex flex-col gap-8">
      {canEdit ? (
        <div className="flex flex-col gap-5">
          <p className="text-[13px] text-ink">여기 적은 값은 본인도 내 정보에서 볼 수 있어요. 비공개 메모는 적지 마세요.</p>
          <Section title="기본 정보" about={superAdmin ? '로그인 이름이나 이메일을 바꾸면 로그인할 때 쓰는 값이 달라져요.' : '로그인 이름과 이메일은 최고 관리자만 바꿀 수 있어요.'} className="-mb-2.5">
            <div className={COLUMNS}>
              <PictureLine id={id} hasPicture={Boolean(picturePath(query.data.picture))} />
            </div>
          </Section>
          <ProfileForm key={JSON.stringify({ ...query.data, picture: null })} id={id} profile={query.data} canSetIdentity={superAdmin} onDirty={onDirty} />
        </div>
      ) : (
        <ProfileFacts profile={query.data} />
      )}
      {superAdmin ? <Attributes id={id} email={email} /> : null}
    </div>
  )
}

/** The profile for someone who may only read it: what is filled in, without fields that look editable. */
function ProfileFacts({ profile }: { profile: Profile }) {
  const basics = [
    { label: '로그인 이름', value: profile.login },
    { label: '이메일', value: profile.email },
    { label: '이름', value: profile.name },
    { label: '휴대폰', value: profile.phoneNumber },
    { label: '텔레그램', value: profile.telegramUsername },
  ]
  // Only what is filled in: a list of empty headings says nothing to someone who cannot fill them.
  const parts = [
    { title: '기본 정보', facts: basics },
    ...GROUPS.map((group) => ({
      title: group.title,
      facts: profile.schema.filter((field) => field.group === group.key).map((field) => ({ label: field.label, value: profile.fields[field.key] })),
    })),
  ]
    .map((part) => ({ ...part, facts: part.facts.filter((fact) => fact.value) }))
    .filter((part) => part.facts.length)
  return (
    <div className="flex flex-col gap-7">
      {parts.map((part) => (
        <Section key={part.title} title={part.title}>
          <Facts>
            {part.facts.map((fact) => (
              <Fact key={fact.label} label={fact.label}>{fact.value}</Fact>
            ))}
          </Facts>
        </Section>
      ))}
    </div>
  )
}

/** The values sent along to apps. They are set in their own dialog; here one sees what is set. */
function Attributes({ id, email }: { id: string; email: string }) {
  const [editing, setEditing] = useState(false)
  // The same entry as the dialog reads and refreshes.
  const { data, error } = useQuery({
    queryKey: ['admin', 'attributes', 'user', id],
    queryFn: () => apiFetch<{ attributes: Record<string, string | number | boolean | null>; updatedAt: string | null }>(`/api/admin/attributes/user/${encodeURIComponent(id)}`),
  })
  const entries = Object.entries(data?.attributes ?? {})
  return (
    <Section
      title="속성"
      count={entries.length}
      about="앱에 토큰이나 SCIM으로 보낼 수 있는 값이에요."
      action={
        <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
          {entries.length ? '속성 바꾸기' : '속성 추가'}
        </Button>
      }
    >
      {error ? (
        <Failed what="속성" />
      ) : entries.length ? (
        <Facts>
          {entries.map(([key, value]) => (
            <Fact key={key} label={<span className="font-mono wrap-anywhere">{key}</span>}>
              {value === null || value === '' ? <span className="text-ink-3">비어 있음</span> : typeof value === 'boolean' ? (value ? '참' : '거짓') : value}
            </Fact>
          ))}
        </Facts>
      ) : data ? (
        <Nothing>아직 없어요.</Nothing>
      ) : null}
      <AttributesDialog target={editing ? { type: 'user', id, label: email } : null} onClose={() => setEditing(false)} />
    </Section>
  )
}

/** One line of the form: the label beside what it names, so two columns of them read like a list. */
const LINE = 'grid grid-cols-[6rem_minmax(0,1fr)] items-start gap-x-3'
const LABEL = 'pt-2 text-[13px] leading-5 font-normal text-ink-2'
const PLAIN = 'py-2 text-[13px] leading-5 wrap-anywhere text-ink'
const COLUMNS = 'grid gap-x-8 gap-y-2.5 md:grid-cols-2'

function Line({ label, id, failure, about, className, children }: { label: string; className?: string; id?: string; failure?: string | null; about?: ReactNode; children: ReactNode }) {
  return (
    <Field className={cn(LINE, className)} data-invalid={failure ? true : undefined}>
      {id ? <FieldLabel htmlFor={id} className={LABEL}>{label}</FieldLabel> : <span className={LABEL}>{label}</span>}
      <div className="flex min-w-0 flex-col gap-1.5">
        {children}
        {failure ? <FieldError>{failure}</FieldError> : null}
        {about ? <FieldDescription className="text-xs">{about}</FieldDescription> : null}
      </div>
    </Field>
  )
}

/** The picture itself is at the top of the page. Outside the form: its dialogs hold forms of their own, whose submits would reach this one. */
function PictureLine({ id, hasPicture }: { id: string; hasPicture: boolean }) {
  const queryClient = useQueryClient()
  return (
    <Line label="사진" className="md:col-span-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-[3px]">
        <ProfilePictureActions endpoint={`/api/admin/users/${id}/picture`} hasPicture={hasPicture} onChanged={() => queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })} />
        <p className="text-xs text-pretty text-ink-2">사용자가 직접 바꾸지 못하게 해 두어도 관리자는 바꿀 수 있어요.</p>
      </div>
    </Line>
  )
}

/** What a value was and what it becomes, each on its own line: two addresses side by side are hard to compare. */
function Change({ from, to }: { from: string; to: string }) {
  return (
    <span className="flex flex-col wrap-anywhere">
      <span className="text-ink-3">{from}</span>
      <span className="text-ink">→ {to}</span>
    </span>
  )
}

const same = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase()

function ProfileForm({ id, profile, canSetIdentity, onDirty }: { id: string; profile: Profile; canSetIdentity: boolean; onDirty: (dirty: boolean) => void }) {
  const queryClient = useQueryClient()
  const [email, setEmail] = useState(profile.email)
  /** Null until typed in: a login name that is the email follows the email, as it does on the server. */
  const [ownLogin, setOwnLogin] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [name, setName] = useState(profile.name)
  const [phone, setPhone] = useState(profile.phoneNumber ?? '')
  const [telegram, setTelegram] = useState(profile.telegramUsername ?? '')
  const [fields, setFields] = useState<Record<string, string>>(profile.fields)
  const [failure, setFailure] = useState<{ message: string; field: FailedField | null } | null>(null)

  const followed = same(profile.login, profile.email) ? email : profile.login
  const login = ownLogin ?? followed
  const emailChanged = canSetIdentity && !same(email, profile.email)
  const loginChanged = canSetIdentity && !same(login, followed)
  const others =
    [name.trim() !== profile.name, phone.trim() !== (profile.phoneNumber ?? ''), telegram.trim() !== (profile.telegramUsername ?? '')].filter(Boolean).length +
    profile.schema.filter((field) => (fields[field.key] ?? '') !== (profile.fields[field.key] ?? '')).length
  const changed = others + Number(emailChanged) + Number(loginChanged)
  const dirty = changed > 0
  useEffect(() => onDirty(dirty), [dirty, onDirty])

  // The save bar can be far from the field the server refused. A confirmation that is closing hands the focus back
  // to the button when it is gone, so this waits for that.
  useEffect(() => {
    if (!failure?.field) return
    const target = FIELD_ID[failure.field]
    const timer = window.setTimeout(() => document.getElementById(target)?.focus(), 300)
    return () => window.clearTimeout(timer)
  }, [failure])

  const save = useMutation({
    mutationFn: () =>
      apiFetch(`/api/admin/users/${id}/profile`, {
        method: 'PUT',
        body: JSON.stringify({
          // Only when changed: the server asks for the full role as soon as either is sent.
          ...(emailChanged ? { email: email.trim() } : {}),
          ...(loginChanged ? { username: login.trim() } : {}),
          name: name.trim(),
          ...(phone.trim() !== (profile.phoneNumber ?? '') ? { phoneNumber: phone.trim() } : {}),
          ...(telegram.trim() !== (profile.telegramUsername ?? '') ? { telegramUsername: telegram.trim() } : {}),
          fields,
        }),
      }),
    onSuccess: async () => {
      setFailure(null)
      setConfirming(false)
      toast.success('프로필을 저장했어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
      // It may be the administrator's own account.
      if (emailChanged || loginChanged) await queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey })
    },
    onError: (error) => {
      setConfirming(false)
      setFailure(
        error instanceof ApiError && /[가-힣]/.test(error.message)
          ? { message: error.message, field: failedField(error) }
          : { message: '저장하지 못했어요.', field: null },
      )
    },
  })

  const phoneKept = Boolean(profile.phoneNumber) && phone.trim() === profile.phoneNumber
  const phoneHint = profile.self
    ? '한국 번호(010)만 넣을 수 있어요. 내 번호는 내 정보에서 문자 코드로 확인해 주세요.'
    : '한국 번호(010)만 넣을 수 있어요. 여기서 지정한 번호는 확인된 번호가 되어 인증 코드를 받으니, 본인 번호가 맞는지 확인하세요.'
  /** For a number that was there before: it was set without counting as verified. */
  const vouch = useMutation({
    mutationFn: () => apiFetch(`/api/admin/users/${id}/profile`, { method: 'PUT', body: JSON.stringify({ phoneNumber: profile.phoneNumber, phoneVerified: true }) }),
    onSuccess: async () => {
      toast.success('확인된 번호로 처리했어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
    },
    onError: (error) => toast.error(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '처리하지 못했어요. 잠시 후 다시 시도하세요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!dirty || save.isPending) return
    setFailure(null)
    if (emailChanged || loginChanged) setConfirming(true)
    else save.mutate()
  }

  function undo() {
    setEmail(profile.email)
    setOwnLogin(null)
    setName(profile.name)
    setPhone(profile.phoneNumber ?? '')
    setTelegram(profile.telegramUsername ?? '')
    setFields(profile.fields)
    setFailure(null)
  }

  const subject = emailChanged && loginChanged ? '이메일과 로그인 이름을' : emailChanged ? '이메일을' : '로그인 이름을'

  const failed = (field: FailedField) => (failure?.field === field ? failure.message : null)

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-6">
      <div className={COLUMNS}>
        {canSetIdentity ? (
          <>
            <Line label="로그인 이름" id="profile-login" failure={failed('username')} about="영문, 숫자, 점, 밑줄, 하이픈으로 3자에서 32자까지, 또는 본인 이메일을 넣어요.">
              <Input
                id="profile-login"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={254}
                value={login}
                aria-invalid={failed('username') ? true : undefined}
                onChange={(event) => setOwnLogin(event.target.value)}
              />
            </Line>
            <Line label="이메일" id="profile-email" failure={failed('email')}>
              <Input
                id="profile-email"
                type="email"
                autoComplete="off"
                spellCheck={false}
                maxLength={254}
                value={email}
                aria-invalid={failed('email') ? true : undefined}
                onChange={(event) => setEmail(event.target.value)}
              />
            </Line>
          </>
        ) : (
          <>
            <Line label="로그인 이름">
              <span className={PLAIN}>{profile.login}</span>
            </Line>
            <Line label="이메일">
              <span className={PLAIN}>{profile.email}</span>
            </Line>
          </>
        )}
        <Line label="이름" id="profile-name" failure={failed('name')}>
          <Input id="profile-name" value={name} maxLength={128} aria-invalid={failed('name') ? true : undefined} onChange={(event) => setName(event.target.value)} />
        </Line>
        <Line label="휴대폰" id="profile-phone" failure={failed('phoneNumber')} about={phoneHint}>
          <div className="flex flex-wrap items-center gap-2">
            <Input id="profile-phone" className="min-w-40 flex-1" inputMode="tel" placeholder="01012345678" value={phone} aria-invalid={failed('phoneNumber') ? true : undefined} onChange={(event) => setPhone(event.target.value)} />
            {phoneKept && profile.phoneVerified ? <Badge variant="success">확인됨</Badge> : null}
            {phoneKept && !profile.phoneVerified ? <Badge variant="warning">확인 전</Badge> : null}
            {phoneKept && !profile.phoneVerified && !profile.self ? (
              <Button type="button" variant="outline" size="sm" disabled={vouch.isPending} onClick={() => vouch.mutate()}>
                {vouch.isPending ? <Spinner /> : null}
                확인된 번호로 처리
              </Button>
            ) : null}
          </div>
        </Line>
        <Line label="텔레그램" id="profile-telegram" failure={failed('telegramUsername')} about="@ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 넣어요. 비우고 저장하면 지워요.">
          <Input
            id="profile-telegram"
            autoComplete="off"
            spellCheck={false}
            placeholder="example_name"
            value={telegram}
            aria-invalid={failed('telegramUsername') ? true : undefined}
            onChange={(event) => setTelegram(event.target.value)}
          />
        </Line>
      </div>
      {GROUPS.map((group) => (
        <Section key={group.key} title={group.title} className="border-t pt-4">
          <div className={COLUMNS}>
            {profile.schema
              .filter((field) => field.group === group.key)
              .map((field) => (
                <Line key={field.key} label={field.label} id={`profile-${field.key}`}>
                  <Input
                    id={`profile-${field.key}`}
                    maxLength={256}
                    value={fields[field.key] ?? ''}
                    onChange={(event) => setFields({ ...fields, [field.key]: event.target.value })}
                  />
                </Line>
              ))}
          </div>
        </Section>
      ))}
      {/* There once something was changed, and in reach from anywhere in the form. */}
      {dirty ? (
        <div className="sticky bottom-0 z-10 flex flex-col gap-2 border-t bg-background py-3">
          {failure && !failure.field ? (
            <Alert variant="destructive">
              <AlertDescription>{failure.message}</AlertDescription>
            </Alert>
          ) : null}
          <div className="flex items-center gap-2">
            <p className="mr-auto min-w-0 text-[13px] text-ink-2" aria-live="polite">
              저장하지 않은 변경 {changed}개
            </p>
            <Button type="button" variant="ghost" disabled={save.isPending} onClick={undo}>
              되돌리기
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </div>
        </div>
      ) : null}
      <ConfirmDialog
        open={confirming}
        title={`${subject} 바꿀까요?`}
        description={[
          `다음부터 새 ${emailChanged && loginChanged ? '이메일이나 로그인 이름으로' : emailChanged ? '이메일로' : '로그인 이름으로'} 로그인해요. ${emailChanged ? '이전' : '지금'} 이메일 주소로 변경 안내 메일을 보내요.`,
          emailChanged ? '새 주소는 본인이 확인하기 전까지 이메일 코드와 비밀번호 찾기에 쓸 수 없어요. 이메일로 사용자를 구분하는 SAML·WS-Fed 앱은 앱의 계정 연결도 고쳐야 할 수 있어요.' : '',
          others ? `다른 변경 ${others}개도 함께 저장해요.` : '',
        ].filter(Boolean).join(' ')}
        details={[
          ...(emailChanged ? [{ label: '이메일', value: <Change from={profile.email} to={email.trim()} /> }] : []),
          ...(!same(login, profile.login) ? [{ label: '로그인 이름', value: <Change from={profile.login} to={login.trim() || '비어 있음'} /> }] : []),
        ]}
        confirmLabel="바꾸기"
        harmless
        pending={save.isPending}
        onConfirm={() => save.mutate()}
        onCancel={() => setConfirming(false)}
      />
    </form>
  )
}
