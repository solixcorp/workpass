import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { KeyRoundIcon, LogOutIcon, MessageSquareIcon, PencilIcon, ShieldCheckIcon } from 'lucide-react'
import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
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
import { authClient } from '@/lib/auth-client'
import { canEditOwn, isFieldLocked, myProfileQuery, type MyProfile } from '@/lib/me'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { ChangePasswordDialog } from './change-password-dialog'
import { ConnectedApps } from './connected-apps'
import { VerifyPhoneDialog } from './verify-phone-dialog'
import { needsReverification, useReverification } from '@/features/security/reverify'

/** One line of a settings list: the title and its value on the left, the control on the right. */
function Row({ label, children, action, note }: { label: string; children: ReactNode; action?: ReactNode; note?: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b px-5 py-3.5 last:border-b-0">
      <div className="flex min-w-0 flex-col gap-0.5">
        <span className="text-sm leading-[1.45] font-medium text-ink">{label}</span>
        <span className="truncate text-[13px] leading-[1.55] text-ink-2">{children}</span>
        {note ? <span className="text-xs text-ink-3">{note}</span> : null}
      </div>
      {action}
    </div>
  )
}

/** A section of the settings list: a 15px heading, then its rows in one hairline box, split by hairlines. */
function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
      <div className="flex flex-col rounded-lg border bg-card">{children}</div>
    </section>
  )
}

/** The person's own page: personal information, security methods and sessions. */
export function MyAccountPage() {
  const profile = useQuery(myProfileQuery)
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [renaming, setRenaming] = useState(false)
  const [settingTelegram, setSettingTelegram] = useState(false)
  const [changingPassword, setChangingPassword] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const [verifying, setVerifying] = useState(false)

  const endAll = useMutation({
    mutationFn: async () => {
      const result = await authClient.revokeSessions()
      if (result.error) throw new Error('failed')
    },
    onSuccess: async () => {
      queryClient.clear()
      toast.success('모든 세션을 종료했어요.')
      await navigate({ to: '/login', replace: true })
    },
    onError: () => {
      toast.error('세션을 종료하지 못했어요.')
      setConfirm(false)
    },
  })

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
  const closedNote = '관리자가 관리하는 항목이에요.'
  const picture = picturePath(me.picture)

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="내 정보" />

      <Card title="개인 정보">
        <Row
          label="프로필 사진"
          note={canEditOwn(me, 'picture') ? undefined : closedNote}
          action={
            canEditOwn(me, 'picture') ? (
              <div className="flex flex-wrap items-center justify-end gap-2">
                <ProfilePictureActions endpoint="/api/me/picture" hasPicture={Boolean(picture)} onChanged={() => queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })} />
              </div>
            ) : undefined
          }
        >
          <Avatar className="size-14">
            <AvatarImage src={picture ?? undefined} alt="" />
            <AvatarFallback>{(me.name || me.email).slice(0, 2).toUpperCase()}</AvatarFallback>
          </Avatar>
        </Row>
        <Row
          label="이름"
          note={canEditOwn(me, 'name') ? undefined : closedNote}
          action={
            canEditOwn(me, 'name') ? (
              <Button variant="outline" size="sm" onClick={() => setRenaming(true)}>
                <PencilIcon data-icon="inline-start" />
                수정
              </Button>
            ) : undefined
          }
        >
          {me.name}
        </Row>
        <Row label="이메일">{me.email}</Row>
        <Row label="로그인 이름">{me.login}</Row>
        <Row
          label="휴대전화"
          note={canEditOwn(me, 'phoneNumber') ? undefined : closedNote}
          action={
            <div className="flex items-center gap-2">
              {me.phoneNumber && !me.phoneVerified ? (
                <Button variant="default" size="sm" disabled={!me.smsAvailable} title={me.smsAvailable ? undefined : '문자 발송이 설정되어 있지 않아요'} onClick={() => setVerifying(true)}>
                  <MessageSquareIcon data-icon="inline-start" />
                  번호 확인
                </Button>
              ) : null}
              {canEditOwn(me, 'phoneNumber') ? (
                <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
                  <PencilIcon data-icon="inline-start" />
                  {me.phoneNumber ? '수정' : '추가'}
                </Button>
              ) : null}
            </div>
          }
        >
          {me.phoneNumber ? (
            <span className="flex items-center gap-2">
              {me.phoneNumber}
              {me.phoneVerified ? <Badge variant="success">확인됨</Badge> : <Badge variant="outline">확인 전</Badge>}
            </span>
          ) : (
            <span className="text-ink-3">등록하지 않았어요</span>
          )}
        </Row>
        <Row
          label="텔레그램 사용자 이름"
          note={canEditOwn(me, 'telegramUsername') ? undefined : closedNote}
          action={
            canEditOwn(me, 'telegramUsername') ? (
              <Button variant="outline" size="sm" onClick={() => setSettingTelegram(true)}>
                <PencilIcon data-icon="inline-start" />
                {me.telegramUsername ? '수정' : '추가'}
              </Button>
            ) : undefined
          }
        >
          {me.telegramUsername ? `@${me.telegramUsername}` : <span className="text-ink-3">등록하지 않았어요</span>}
        </Row>
        {me.fields.title || me.fields.department || me.fields.organization || me.fields.manager ? (
          <>
            {me.fields.title ? <Row label="직함">{me.fields.title}</Row> : null}
            {me.fields.department ? <Row label="부서">{me.fields.department}</Row> : null}
            {me.fields.organization ? <Row label="조직">{me.fields.organization}</Row> : null}
            {me.fields.manager ? <Row label="관리자">{me.fields.manager}</Row> : null}
          </>
        ) : null}
        <p className="px-5 py-3 text-xs text-ink-3">직함과 부서 같은 업무 정보는 관리자가 관리해요. 확인을 마친 번호만 2차 인증 코드를 받는 데 쓰여요.{me.phoneNumber && !me.phoneVerified && !me.smsAvailable ? ' 지금은 문자 발송이 설정되어 있지 않아서 번호를 확인할 수 없어요.' : ''}</p>
      </Card>

      <Card title="보안 방법">
        <Row
          label="비밀번호"
          action={
            <Button variant="outline" size="sm" onClick={() => setChangingPassword(true)}>
              <KeyRoundIcon data-icon="inline-start" />
              바꾸기
            </Button>
          }
        >
          바꾸면 다른 기기에서는 로그아웃돼요.
        </Row>
        <Row
          label="2차 인증"
          action={
            <Button asChild variant="outline" size="sm">
              <Link to="/security">
                <ShieldCheckIcon data-icon="inline-start" />
                관리
              </Link>
            </Button>
          }
        >
          {me.twoFactorEnabled ? '사용 중' : '사용하지 않음'}
        </Row>
        <p className="px-5 py-3 text-xs text-ink-3">패스키, 인증 앱, 보안 토큰과 신뢰한 기기는 보안 화면에서 관리해요.</p>
      </Card>

      <ConnectedApps />

      <Card title="앱 로그인 확장 프로그램">
        <Row label="브라우저 확장 프로그램" action={<div className="flex flex-wrap gap-2"><Button asChild variant="outline" size="sm"><a href="/api/swa/extension/manifest.json" download>manifest.json 받기</a></Button><Button asChild variant="outline" size="sm"><a href="/api/swa/extension/content-script.js" download>content-script.js 받기</a></Button></div>}>
          앱 로그인에 필요한 확장 프로그램 파일을 받아요.
        </Row>
      </Card>

      <Card title="세션">
        <Row
          label="로그인한 모든 기기"
          action={
            <Button variant="destructive-ghost" size="sm" onClick={() => setConfirm(true)}>
              <LogOutIcon data-icon="inline-start" />
              모든 세션 종료
            </Button>
          }
        >
          지금 쓰는 기기를 포함해 모든 기기에서 로그아웃해요.
        </Row>
      </Card>

      {me.phoneNumber ? <VerifyPhoneDialog key={`verify-${verifying}`} open={verifying} phone={me.phoneNumber} onClose={() => setVerifying(false)} /> : null}
      <PhoneDialog key={String(editing)} open={editing} onOpenChange={setEditing} me={me} />
      <ChangePasswordDialog key={`pw-${changingPassword}`} open={changingPassword} onOpenChange={setChangingPassword} email={me.email} />
      <NameDialog key={`name-${renaming}`} open={renaming} onOpenChange={setRenaming} me={me} />
      <TelegramDialog key={`telegram-${settingTelegram}`} open={settingTelegram} onOpenChange={setSettingTelegram} me={me} />
      <AlertDialog open={confirm} onOpenChange={(open) => !endAll.isPending && setConfirm(open)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>모든 세션을 종료할까요?</AlertDialogTitle>
            <AlertDialogDescription>이 기기를 포함해 로그인해 둔 모든 기기에서 로그아웃되고, 다시 로그인해야 해요.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={endAll.isPending}>취소</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={endAll.isPending}
              onClick={(event) => {
                event.preventDefault()
                endAll.mutate()
              }}
            >
              세션 종료
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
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
