import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ProfilePictureActions } from '@/components/profile-picture-editor'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch, ApiError } from '@/lib/api'
import { picturePath } from '@/lib/picture'
import { Failed, Loading, Panel, useUserData } from './shared'

type Profile = {
  login: string
  name: string
  email: string
  phoneNumber: string | null
  telegramUsername: string | null
  picture?: string | null
  fields: Record<string, string>
  schema: Array<{ key: string; label: string; group: 'identity' | 'work' | 'contact' | 'locale' }>
}

type FailedField = 'name' | 'phoneNumber' | 'telegramUsername'

/** The 400 body names no field, so a message is matched to the field it opens with; anything else stays form-level. */
function failedField(error: ApiError): FailedField | null {
  if (error.status === 409) return 'phoneNumber'
  if (error.message.startsWith('이름은')) return 'name'
  if (error.message.startsWith('휴대전화 번호')) return 'phoneNumber'
  if (error.message.startsWith('텔레그램 사용자 이름')) return 'telegramUsername'
  return null
}

const GROUPS: Array<{ key: Profile['schema'][number]['group']; title: string }> = [
  { key: 'identity', title: '이름과 호칭' },
  { key: 'work', title: '업무' },
  { key: 'contact', title: '연락처와 주소' },
  { key: 'locale', title: '언어와 시간대' },
]

export function ProfileTab({ id, canEdit }: { id: string; canEdit: boolean }) {
  const query = useUserData<Profile>(id, 'profile')
  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="프로필" />
  if (!canEdit) return <ProfileFacts profile={query.data} />
  // The picture changes through its own requests, so it stays out of the key: a new picture must not reset unsaved edits below.
  return (
    <div className="flex flex-col gap-8">
      <PicturePanel id={id} profile={query.data} />
      <ProfileForm key={JSON.stringify({ ...query.data, picture: null })} id={id} profile={query.data} />
    </div>
  )
}

/** The profile for someone who may only read it: what is filled in, without fields that look editable. */
function ProfileFacts({ profile }: { profile: Profile }) {
  const basics = [
    { label: '로그인 이름', value: profile.login },
    { label: '이메일', value: profile.email },
    { label: '이름', value: profile.name },
    { label: '휴대전화', value: profile.phoneNumber },
    { label: '텔레그램 사용자 이름', value: profile.telegramUsername },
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
    <div className="flex flex-col gap-8">
      {parts.map((part) => (
        <Panel key={part.title} title={part.title}>
          <dl className="divide-y border-y">
            {part.facts.map((fact) => (
              <div key={fact.label} className="grid gap-0.5 py-2.5 text-sm sm:grid-cols-[12rem_minmax(0,1fr)] sm:gap-6">
                <dt className="text-ink-2">{fact.label}</dt>
                <dd className="min-w-0 break-words text-ink">{fact.value}</dd>
              </div>
            ))}
          </dl>
        </Panel>
      ))}
    </div>
  )
}

function PicturePanel({ id, profile }: { id: string; profile: Profile }) {
  const queryClient = useQueryClient()
  const picture = picturePath(profile.picture)
  return (
    <Panel title="프로필 사진" description="정사각형으로 잘라 올려요. 사용자가 직접 바꾸지 못하게 해 두어도 관리자는 바꿀 수 있어요.">
      <div className="flex flex-wrap items-center gap-4">
        <Avatar className="size-16">
          <AvatarImage src={picture ?? undefined} alt="" />
          <AvatarFallback>{(profile.name || profile.email).slice(0, 2).toUpperCase()}</AvatarFallback>
        </Avatar>
        <div className="flex flex-wrap items-center gap-2">
          <ProfilePictureActions endpoint={`/api/admin/users/${id}/picture`} hasPicture={Boolean(picture)} onChanged={() => queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })} />
        </div>
      </div>
    </Panel>
  )
}

function ProfileForm({ id, profile }: { id: string; profile: Profile }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState(profile.name)
  const [phone, setPhone] = useState(profile.phoneNumber ?? '')
  const [telegram, setTelegram] = useState(profile.telegramUsername ?? '')
  const [fields, setFields] = useState<Record<string, string>>(profile.fields)
  const [failure, setFailure] = useState<{ message: string; field: FailedField | null } | null>(null)

  const save = useMutation({
    mutationFn: () =>
      apiFetch(`/api/admin/users/${id}/profile`, {
        method: 'PUT',
        body: JSON.stringify({
          name: name.trim(),
          phoneNumber: phone.trim(),
          ...(telegram.trim() !== (profile.telegramUsername ?? '') ? { telegramUsername: telegram.trim() } : {}),
          fields,
        }),
      }),
    onSuccess: async () => {
      setFailure(null)
      toast.success('프로필을 저장했어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
    },
    onError: (error) =>
      setFailure(
        error instanceof ApiError && /[가-힣]/.test(error.message)
          ? { message: error.message, field: failedField(error) }
          : { message: '저장하지 못했어요.', field: null },
      ),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    save.mutate()
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-8">
      <Panel title="기본 정보" description="로그인 이름과 이메일은 여기서 바꿀 수 없어요.">
        <FieldGroup className="grid gap-4 md:grid-cols-2">
          <Field>
            <FieldLabel htmlFor="profile-login">로그인 이름</FieldLabel>
            <Input id="profile-login" value={profile.login} readOnly />
          </Field>
          <Field>
            <FieldLabel htmlFor="profile-email">이메일</FieldLabel>
            <Input id="profile-email" value={profile.email} readOnly />
          </Field>
          <Field data-invalid={failure?.field === 'name' ? true : undefined}>
            <FieldLabel htmlFor="profile-name">이름</FieldLabel>
            <Input id="profile-name" value={name} maxLength={128} aria-invalid={failure?.field === 'name' ? true : undefined} onChange={(event) => setName(event.target.value)} />
            {failure?.field === 'name' ? <FieldError>{failure.message}</FieldError> : null}
          </Field>
          <Field data-invalid={failure?.field === 'phoneNumber' ? true : undefined}>
            <FieldLabel htmlFor="profile-phone">휴대전화</FieldLabel>
            <Input id="profile-phone" inputMode="tel" placeholder="01012345678" value={phone} aria-invalid={failure?.field === 'phoneNumber' ? true : undefined} onChange={(event) => setPhone(event.target.value)} />
            <FieldDescription>한국 휴대전화 번호(010)만 넣을 수 있어요. 본인이 확인하기 전에는 인증 코드를 보내는 데 쓰이지 않아요.</FieldDescription>
            {failure?.field === 'phoneNumber' ? <FieldError>{failure.message}</FieldError> : null}
          </Field>
          <Field data-invalid={failure?.field === 'telegramUsername' ? true : undefined}>
            <FieldLabel htmlFor="profile-telegram">텔레그램 사용자 이름</FieldLabel>
            <Input
              id="profile-telegram"
              autoComplete="off"
              spellCheck={false}
              placeholder="example_name"
              value={telegram}
              aria-invalid={failure?.field === 'telegramUsername' ? true : undefined}
              onChange={(event) => setTelegram(event.target.value)}
            />
            <FieldDescription>@ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 넣어요. 비워 두고 저장하면 지워요.</FieldDescription>
            {failure?.field === 'telegramUsername' ? <FieldError>{failure.message}</FieldError> : null}
          </Field>
        </FieldGroup>
      </Panel>
      {GROUPS.map((group) => (
        <Panel key={group.key} title={group.title}>
          <FieldGroup className="grid gap-4 md:grid-cols-2">
            {profile.schema
              .filter((field) => field.group === group.key)
              .map((field) => (
                <Field key={field.key}>
                  <FieldLabel htmlFor={`profile-${field.key}`}>{field.label}</FieldLabel>
                  <Input
                    id={`profile-${field.key}`}
                    maxLength={256}
                    value={fields[field.key] ?? ''}
                    onChange={(event) => setFields({ ...fields, [field.key]: event.target.value })}
                  />
                </Field>
              ))}
          </FieldGroup>
        </Panel>
      ))}
      {failure && !failure.field ? (
        <Alert variant="destructive">
          <AlertDescription>{failure.message}</AlertDescription>
        </Alert>
      ) : null}
      <div>
        <Button type="submit" disabled={save.isPending}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </div>
    </form>
  )
}
