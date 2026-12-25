import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { ChevronRightIcon } from 'lucide-react'
import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ProfilePictureActions } from '@/components/profile-picture-editor'
import { ApiError, apiFetch } from '@/lib/api'
import { canEditOwn, isFieldLocked, myProfileQuery, type MyProfile, type SelfEditField } from '@/lib/me'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { detailSections, myDetailsQuery } from './my-details'
import { failureText, impersonationNote, lockNote } from './account-text'
import { EmailDialog, UsernameDialog } from './identity-dialogs'
import { PhoneDialog } from './phone-dialog'
import { SwaApps } from './swa-apps'

const ROW = 'flex min-h-13 w-full items-center gap-4 px-5 py-3 text-left'

/**
 * One line of the person's information: what it is, then its value. With `onEdit` the whole line opens the change
 * and has an arrow to say so; without it, it is only there to be read. With both, `action` is a button of its own
 * on a line that opens the change everywhere else.
 */
function Row({ label, children, action, onEdit }: { label: string; children?: ReactNode; action?: ReactNode; onEdit?: () => void }) {
  const text = (
    <span className="flex min-w-0 flex-1 flex-col gap-0.5 sm:flex-row sm:items-center sm:gap-4">
      <span className="shrink-0 text-[13px] leading-[1.55] text-ink-2 sm:w-40">{label}</span>
      <span className="min-w-0 text-sm leading-[1.45] wrap-anywhere text-ink">{children ?? <span className="text-ink-3">등록하지 않았어요</span>}</span>
    </span>
  )
  if (!onEdit) {
    return (
      <div className={ROW}>
        {text}
        {action}
      </div>
    )
  }
  const arrow = <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
  if (action) {
    return (
      <div className={cn(ROW, 'relative hover:bg-surface-2')}>
        {/* Under the other button, which is positioned and comes later, so both can be pressed. */}
        <button type="button" onClick={onEdit} className={cn('absolute inset-0', ROW_BUTTON, 'hover:bg-transparent')}>
          <span className="sr-only">{label} 수정</span>
        </button>
        {text}
        <span className="relative shrink-0">{action}</span>
        {arrow}
      </div>
    )
  }
  return (
    // The line between rows is the wrapper's: a button's own border has the button's colour.
    <div>
      <button type="button" onClick={onEdit} className={cn(ROW, ROW_BUTTON)}>
        {text}
        <span className="sr-only">{children ? '수정' : '추가'}</span>
        {arrow}
      </button>
    </div>
  )
}

const ROW_BUTTON = 'cursor-pointer outline-none hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color)'

/** A section of the settings list: a 15px heading, its rows in one hairline box, and a word about them under it. */
function Card({ title, note, children }: { title: string; note?: string | null; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
      <div className="flex flex-col divide-y overflow-hidden rounded-lg border bg-card">{children}</div>
      {note ? <p className="text-xs break-keep text-ink-3">{note}</p> : null}
    </section>
  )
}

/** The person's own page: who they are and how to reach them. Signing in, devices and connected apps are on 보안. */
export function MyAccountPage() {
  const profile = useQuery(myProfileQuery)
  const session = useQuery(sessionQuery)
  const queryClient = useQueryClient()
  const [phoneMode, setPhoneMode] = useState<'change' | 'prove' | null>(null)
  const [renaming, setRenaming] = useState(false)
  const [settingTelegram, setSettingTelegram] = useState(false)
  const [changingEmail, setChangingEmail] = useState(false)
  const [changingLogin, setChangingLogin] = useState(false)

  if (profile.isPending) {
    return (
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-8 pt-5 sm:pt-10">
        <Skeleton className="h-9 w-40" />
        <Skeleton className="h-56 w-full rounded-lg" />
      </div>
    )
  }
  if (profile.error) {
    return (
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
        <PageHeader title="내 정보" />
        <Alert variant="destructive">
          <AlertDescription>내 정보를 불러오지 못했어요.</AlertDescription>
        </Alert>
      </div>
    )
  }
  const me = profile.data
  const picture = picturePath(me.picture)
  const open = (field: SelfEditField, edit: () => void) => (canEditOwn(me, field) ? edit : undefined)
  // Said once under each section instead of beside every closed line.
  // An administrator signed in as this person cannot change these three, whatever the settings say.
  const impersonated = Boolean((session.data?.session as { impersonatedBy?: unknown } | undefined)?.impersonatedBy)
  const asOther: SelfEditField[] = ['phoneNumber', 'email', 'username']
  const closed = (fields: Array<[SelfEditField, string]>) => {
    const shut = fields.filter(([field]) => !canEditOwn(me, field))
    const held = (field: SelfEditField) => impersonated && asOther.includes(field)
    return [lockNote(shut.filter(([field]) => !held(field)).map(([, label]) => label)), impersonationNote(shut.filter(([field]) => held(field)).map(([, label]) => label))].filter(Boolean).join(' ') || null
  }
  const fixed = closed([['picture', '프로필 사진'], ['name', '이름'], ['email', '이메일'], ['username', '로그인 이름']])
  const fixedContact = closed([['phoneNumber', '휴대폰'], ['telegramUsername', '텔레그램 사용자 이름']])
  const unproven = Boolean(me.phoneNumber) && !me.phoneVerified
  // A closed number can still be confirmed by its owner (not by an administrator signed in as them); only a new one needs the field open.
  const canProve = unproven && me.smsAvailable && !impersonated
  const contactNote = [fixedContact, canProve && !canEditOwn(me, 'phoneNumber') ? '번호 확인은 직접 할 수 있어요.' : null].filter(Boolean).join(' ') || null
  // Without SMS there is no way to add a number, so an empty line does not open anything.
  const editPhone = me.phoneNumber || me.smsAvailable ? open('phoneNumber', () => setPhoneMode('change')) : undefined

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="내 정보" />

      <Card title="기본 정보" note={fixed}>
        <Row
          label="프로필 사진"
          action={
            canEditOwn(me, 'picture') ? (
              <div className="flex flex-wrap items-center justify-end gap-2 max-md:[&_button]:min-h-10">
                <ProfilePictureActions endpoint="/api/me/picture" hasPicture={Boolean(picture)} onChanged={() => queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })} />
              </div>
            ) : undefined
          }
        >
          <Avatar className="size-11">
            <AvatarImage src={picture ?? undefined} alt="" />
            <AvatarFallback>{(me.name || me.email).slice(0, 2).toUpperCase()}</AvatarFallback>
          </Avatar>
        </Row>
        <Row label="이름" onEdit={open('name', () => setRenaming(true))}>
          {me.name}
        </Row>
        <Row label="이메일" onEdit={open('email', () => setChangingEmail(true))}>
          {me.email}
        </Row>
        <Row label="로그인 이름" onEdit={open('username', () => setChangingLogin(true))}>
          {me.login}
        </Row>
      </Card>

      <Card title="연락처" note={contactNote}>
        <Row
          label="휴대폰"
          onEdit={editPhone}
          action={
            canProve ? (
              <Button size="sm" className="max-md:min-h-10" onClick={() => setPhoneMode('prove')}>
                번호 확인
              </Button>
            ) : undefined
          }
        >
          {me.phoneNumber ? (
            <span className="flex flex-col gap-0.5">
              <span className="flex flex-wrap items-center gap-2">
                {me.phoneNumber}
                {me.phoneVerified ? <Badge variant="success">확인됨</Badge> : <Badge variant="warning">확인 필요</Badge>}
              </span>
              {unproven && !me.smsAvailable && !impersonated ? <span className="text-[13px] break-keep text-ink-2">지금은 문자를 보낼 수 없어서 확인할 수 없어요.</span> : null}
            </span>
          ) : me.smsAvailable ? null : (
            <span className="text-ink-3">지금은 문자를 보낼 수 없어서 등록할 수 없어요</span>
          )}
        </Row>
        <Row label="텔레그램 사용자 이름" onEdit={open('telegramUsername', () => setSettingTelegram(true))}>
          {me.telegramUsername ? `@${me.telegramUsername}` : null}
        </Row>
      </Card>

      <DetailsEntry />

      <SwaApps />

      {phoneMode ? <PhoneDialog mode={phoneMode} open onClose={() => setPhoneMode(null)} me={me} /> : null}
      {changingEmail ? <EmailDialog open onClose={() => setChangingEmail(false)} me={me} /> : null}
      {changingLogin ? <UsernameDialog open onClose={() => setChangingLogin(false)} me={me} /> : null}
      <NameDialog key={`name-${renaming}`} open={renaming} onOpenChange={setRenaming} me={me} />
      <TelegramDialog key={`telegram-${settingTelegram}`} open={settingTelegram} onOpenChange={setSettingTelegram} me={me} />
    </div>
  )
}

/**
 * The way to 추가 정보, there only when that page has something on it. A failed read keeps the way open, so it
 * does not pass for having nothing; the page says what happened and reads again.
 */
function DetailsEntry() {
  const details = useQuery(myDetailsQuery)
  const titles = details.data ? detailSections(details.data).map((section) => section.title) : []
  if (!titles.length && !(details.isError && !details.data)) return null
  return (
    <Link to="/me/details" className={cn(ROW, ROW_BUTTON, 'rounded-lg border bg-card')}>
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="text-sm leading-[1.45] text-ink">추가 정보</span>
        {titles.length ? <span className="text-[13px] leading-[1.55] break-keep text-ink-2">{titles.join(' · ')}</span> : null}
      </span>
      <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
    </Link>
  )
}

function NameDialog({ open, onOpenChange, me }: { open: boolean; onOpenChange: (open: boolean) => void; me: MyProfile }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState(me.name)
  const [failure, setFailure] = useState<string | null>(null)

  const save = useMutation({
    mutationFn: () => apiFetch('/api/me/profile', { method: 'PUT', body: JSON.stringify({ name: name.trim() }) }),
    onSuccess: async () => {
      toast.success('이름을 저장했어요.')
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey }),
        queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey }),
      ])
      onOpenChange(false)
    },
    onError: (error) => {
      setFailure(failureText(error, 'name'))
      if (isFieldLocked(error) || (error instanceof ApiError && error.status === 409)) void queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (!name.trim()) {
      setFailure('이름을 입력하세요.')
      return
    }
    save.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !save.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>이름 수정</DialogTitle>
            <DialogDescription>다른 사람에게 보이는 이름이에요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel htmlFor="my-name">이름</FieldLabel>
              <Input id="my-name" autoComplete="name" maxLength={128} value={name} onChange={(event) => setName(event.target.value)} />
            </Field>
          </FieldGroup>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={() => onOpenChange(false)}>
              취소
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function TelegramDialog({ open, onOpenChange, me }: { open: boolean; onOpenChange: (open: boolean) => void; me: MyProfile }) {
  const queryClient = useQueryClient()
  const [handle, setHandle] = useState(me.telegramUsername ?? '')
  const [failure, setFailure] = useState<string | null>(null)

  const save = useMutation({
    mutationFn: () => apiFetch('/api/me/profile', { method: 'PUT', body: JSON.stringify({ telegramUsername: handle.trim() }) }),
    onSuccess: async () => {
      toast.success(handle.trim() ? '텔레그램 사용자 이름을 저장했어요.' : '텔레그램 사용자 이름을 지웠어요.')
      await queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
      onOpenChange(false)
    },
    onError: (error) => {
      setFailure(failureText(error, 'name'))
      if (isFieldLocked(error)) void queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    save.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !save.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>텔레그램 사용자 이름</DialogTitle>
            <DialogDescription>@ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 적어 주세요. 비워 두고 저장하면 지워요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel htmlFor="my-telegram">텔레그램 사용자 이름</FieldLabel>
              <Input id="my-telegram" autoComplete="off" spellCheck={false} placeholder="example_name" aria-invalid={failure ? true : undefined} value={handle} onChange={(event) => setHandle(event.target.value)} />
            </Field>
          </FieldGroup>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={() => onOpenChange(false)}>
              취소
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
