import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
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
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ProfilePictureActions } from '@/components/profile-picture-editor'
import { ApiError, apiFetch } from '@/lib/api'
import { canEditOwn, isFieldLocked, myProfileQuery, type MyProfile, type SelfEditField } from '@/lib/me'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { SwaApps } from './swa-apps'
import { VerifyPhoneDialog } from './verify-phone-dialog'
import { needsReverification, useReverification } from '@/features/security/reverify'

const ROW = 'flex min-h-13 w-full items-center gap-4 px-5 py-3 text-left'

/**
 * One line of the person's information: what it is, then its value. With `onEdit` the whole line opens the change
 * and has an arrow to say so; without it, it is only there to be read.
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
  return (
    // The line between rows is the wrapper's: a button's own border has the button's colour.
    <div>
      <button type="button" onClick={onEdit} className={cn(ROW, ROW_BUTTON)}>
        {text}
        <span className="sr-only">{children ? '수정' : '추가'}</span>
        <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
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
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [renaming, setRenaming] = useState(false)
  const [settingTelegram, setSettingTelegram] = useState(false)
  const [verifying, setVerifying] = useState(false)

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
  // Said once under the section instead of beside every closed line.
  const fixed = [canEditOwn(me, 'picture') ? null : '프로필 사진', canEditOwn(me, 'name') ? null : '이름', '이메일', me.login !== me.email ? '로그인 이름' : null].filter(Boolean).join(', ')
  const fixedContact = [canEditOwn(me, 'telegramUsername') ? null : '텔레그램은', canEditOwn(me, 'phoneNumber') ? null : '휴대전화는'].filter(Boolean)
  const work = ([['직함', me.fields.title], ['부서', me.fields.department], ['조직', me.fields.organization], ['관리자', me.fields.manager]] as const).filter(([, value]) => value)

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="내 정보" />

      <Card title="기본 정보" note={`${fixed}은 관리자만 바꿀 수 있어요.`}>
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
        <Row label="이메일">{me.email}</Row>
        {me.login !== me.email ? <Row label="로그인 이름">{me.login}</Row> : null}
      </Card>

      <Card title="연락처" note={fixedContact.length ? `${fixedContact.join(' ')} 관리자만 바꿀 수 있어요.`.replace('텔레그램은 휴대전화는', '텔레그램과 휴대전화는') : null}>
        <Row label="휴대전화" onEdit={open('phoneNumber', () => setEditing(true))}>
          {me.phoneNumber ? (
            <span className="flex flex-wrap items-center gap-2">
              {me.phoneNumber}
              {me.phoneVerified ? <Badge variant="success">확인됨</Badge> : <Badge variant="outline">확인 전</Badge>}
            </span>
          ) : null}
        </Row>
        {me.phoneNumber && !me.phoneVerified ? (
          <div className={cn(ROW, 'justify-between')}>
            <p className="text-[13px] leading-[1.55] break-keep text-ink-2">
              {me.smsAvailable ? '번호를 확인하면 2차 인증 코드를 문자로 받을 수 있어요.' : '지금은 문자를 보낼 수 없어서 번호를 확인할 수 없어요.'}
            </p>
            {me.smsAvailable ? (
              <Button size="sm" className="max-md:min-h-10" onClick={() => setVerifying(true)}>
                번호 확인
              </Button>
            ) : null}
          </div>
        ) : null}
        <Row label="텔레그램 사용자 이름" onEdit={open('telegramUsername', () => setSettingTelegram(true))}>
          {me.telegramUsername ? `@${me.telegramUsername}` : null}
        </Row>
      </Card>

      {work.length ? (
        <Card title="업무 정보" note="업무 정보는 관리자만 바꿀 수 있어요.">
          {work.map(([label, value]) => (
            <Row key={label} label={label}>
              {value}
            </Row>
          ))}
        </Card>
      ) : null}

      <SwaApps />

      {me.phoneNumber ? <VerifyPhoneDialog key={`verify-${verifying}`} open={verifying} phone={me.phoneNumber} onClose={() => setVerifying(false)} /> : null}
      <PhoneDialog key={String(editing)} open={editing} onOpenChange={setEditing} me={me} />
      <NameDialog key={`name-${renaming}`} open={renaming} onOpenChange={setRenaming} me={me} />
      <TelegramDialog key={`telegram-${settingTelegram}`} open={settingTelegram} onOpenChange={setSettingTelegram} me={me} />
    </div>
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
      setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '저장하지 못했어요.')
      if (isFieldLocked(error)) void queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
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
            <DialogDescription>다른 사람에게 보이는 이름이에요. 로그인에 쓰는 이메일은 관리자만 바꿀 수 있어요.</DialogDescription>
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

function PhoneDialog({ open, onOpenChange, me }: { open: boolean; onOpenChange: (open: boolean) => void; me: MyProfile }) {
  const queryClient = useQueryClient()
  const [phone, setPhone] = useState(me.phoneNumber ?? '')
  const [failure, setFailure] = useState<string | null>(null)
  const reverify = useReverification()

  const save = useMutation({
    mutationFn: () => apiFetch('/api/me/profile', { method: 'PUT', body: JSON.stringify({ phoneNumber: phone.trim() }) }),
    onSuccess: async () => {
      toast.success(phone.trim() ? '휴대전화 번호를 저장했어요.' : '휴대전화 번호를 지웠어요.')
      await queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
      onOpenChange(false)
    },
    onError: (error) => {
      // Once a factor exists, the number that receives codes changes only after the session re-proves itself.
      if (needsReverification(error)) {
        void reverify.ask(() => save.mutate())
        return
      }
      setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '저장하지 못했어요.')
      if (isFieldLocked(error)) void queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    save.mutate()
  }

  return (
    <>
      {reverify.dialog}
      <Dialog open={open} onOpenChange={(next) => !save.isPending && onOpenChange(next)}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={submit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>휴대전화</DialogTitle>
              <DialogDescription>한국 휴대전화 번호(010)만 쓸 수 있고, 숫자만 적어 주세요. 비워 두고 저장하면 번호를 지워요.</DialogDescription>
            </DialogHeader>
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="my-phone">휴대전화 번호</FieldLabel>
                <Input id="my-phone" inputMode="tel" autoComplete="tel" placeholder="01012345678" value={phone} onChange={(event) => setPhone(event.target.value)} />
                <FieldDescription>번호를 바꾸면 확인 전 상태로 돌아가요.</FieldDescription>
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
    </>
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
      setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '저장하지 못했어요.')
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
