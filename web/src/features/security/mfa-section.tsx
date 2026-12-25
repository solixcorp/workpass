import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import { CheckIcon, CopyIcon, DownloadIcon } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { CopyValue } from '@/components/copy-value'
import { opaqueConfirmPassword } from '@/lib/opaque'
import { passwordWaitText } from '@/lib/password-wait'
import { formatDateTime, formatDay } from '@/lib/format'
import { enrollmentKey, type EnrollmentView } from '@/lib/mfa'
import { sessionQuery } from '@/lib/queries'
import { savePdf, saveText } from './backup-file'
import { useWithPush } from '@/features/auth/use-with-push'
import { TwoFactorForm } from '@/features/auth/two-factor-form'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { RowMenu, SubRow } from './row'

function message(error: { message?: string } | null | undefined, fallback: string) {
  return error?.message && /[가-힣]/.test(error.message) ? error.message : fallback
}

/** Closes a dialog on its last step. A plain button: closing puts the first step's submit button in its place, and
    the same click would send that step again (new backup codes, just after the old ones were saved). */
const DoneButton = (props: { onClick: () => void; children: string }) => <Button type="button" {...props} />

/** The enrollment dialogs on their own, for screens that open one method at a time (the sign-in card). */
export function EnrollmentDialogs({
  view,
  kind,
  onClose,
}: {
  view: EnrollmentView
  kind: 'totp' | 'otp' | 'hotp' | null
  onClose: () => void
}) {
  // Confirming a first factor starts a new session, for which the server asks for the check again. What is
  // set up by then only has its backup codes left to show, and the check must not take their place.
  const [confirmed, setConfirmed] = useState(false)
  function close() {
    setConfirmed(false)
    onClose()
  }
  if (view.verification.required && !confirmed) {
    return <VerificationDialog view={view} open={kind !== null} onClose={onClose} />
  }
  return (
    <>
      <TotpDialog view={view} open={kind === 'totp'} onConfirmed={() => setConfirmed(true)} onClose={close} />
      <OtpDialog view={view} open={kind === 'otp'} onClose={close} />
      <HotpDialog view={view} open={kind === 'hotp'} onConfirmed={() => setConfirmed(true)} onClose={close} />
    </>
  )
}

/** Adding a factor needs the password again and an existing method or a code sent to the account. */
export function VerificationDialog({ view, open, onClose }: { view: EnrollmentView; open: boolean; onClose: () => void }) {
  const refresh = useRefresh()
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [sent, setSent] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { blockedReason, steps } = view.verification
  const ui = useWithPush({ ...view.verification.ui, push: open && steps.secondMode === 'existing' })

  function close() {
    setPassword('')
    setCode('')
    setSent(false)
    setError(null)
    onClose()
  }

  async function confirmPassword(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    const result = await opaqueConfirmPassword(password)
    setPending(false)
    setPassword('')
    if (result === 'ok') {
      await refresh()
      return
    }
    setError(
      result === 'invalid'
        ? '비밀번호가 올바르지 않아요.'
        : result === 'rate_limited'
          ? passwordWaitText()
          : result === 'no_password'
            ? '이 계정에는 확인할 비밀번호가 없어요. 관리자에게 문의하세요.'
            : '확인하지 못했어요. 잠시 후 다시 시도하세요.',
    )
  }

  async function sendCode() {
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/gate/code/start', { method: 'POST' })
      setCode('')
      setSent(true)
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : '코드를 보내지 못했어요.')
    }
    setPending(false)
  }

  async function confirmCode(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/gate/code/confirm', { method: 'POST', body: JSON.stringify({ code }) })
      setCode('')
      setSent(false)
      await refresh()
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : '확인하지 못했어요.')
    }
    setPending(false)
  }

  const step = !steps.passwordOk ? 'password' : !steps.secondOk ? 'second' : 'done'

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>본인 확인</DialogTitle>
          <DialogDescription>
            {step === 'password'
              ? '1/2 계정 비밀번호를 다시 입력하세요.'
              : steps.secondMode === 'email'
                ? sent ? `2/2 ${view.labels.otpDestination}로 보낸 코드를 입력하세요.` : '2/2 확인 코드를 받아 본인임을 확인하세요.'
                : '2/2 이미 등록한 인증 수단 중 하나로 확인하세요.'}
          </DialogDescription>
        </DialogHeader>
        {blockedReason ? (
          <>
            <Alert><AlertDescription>{blockedReason}</AlertDescription></Alert>
            <DialogFooter><Button variant="outline" onClick={close}>닫기</Button></DialogFooter>
          </>
        ) : step === 'password' ? (
          <form onSubmit={confirmPassword} className="flex flex-col gap-4">
            <FieldGroup>
              <Field data-invalid={error ? true : undefined}>
                <FieldLabel htmlFor="mfa-gate-password">계정 비밀번호</FieldLabel>
                <Input
                  id="mfa-gate-password"
                  type="password"
                  autoComplete="current-password"
                  autoFocus
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
                {error ? <FieldError>{error}</FieldError> : null}
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={close}>취소</Button>
              <Button type="submit" disabled={pending || !password}>
                {pending ? <Spinner data-icon="inline-start" /> : null}
                확인
              </Button>
            </DialogFooter>
          </form>
        ) : steps.secondMode === 'email' ? (
          sent ? (
            <form onSubmit={confirmCode} className="flex flex-col gap-4">
              <FieldGroup>
                <Field data-invalid={error ? true : undefined}>
                  <FieldLabel htmlFor="mfa-gate-code">확인 코드</FieldLabel>
                  <CodeInput id="mfa-gate-code" value={code} onChange={setCode} />
                  <FieldDescription>10분 안에 입력하세요.</FieldDescription>
                  {error ? <FieldError>{error}</FieldError> : null}
                </Field>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" disabled={pending} onClick={sendCode}>다시 보내기</Button>
                <Button type="submit" disabled={pending || code.length !== 6}>
                  {pending ? <Spinner data-icon="inline-start" /> : null}
                  확인
                </Button>
              </DialogFooter>
            </form>
          ) : (
            <div className="flex flex-col gap-4">
              <p className="text-sm text-ink-2">등록된 인증 수단이 없어 {view.labels.otpDestination}로 확인 코드를 보내요.</p>
              {error ? <FieldError>{error}</FieldError> : null}
              <DialogFooter>
                <Button type="button" variant="outline" onClick={close}>취소</Button>
                <Button type="button" disabled={pending} onClick={sendCode}>
                  {pending ? <Spinner data-icon="inline-start" /> : null}
                  코드 보내기
                </Button>
              </DialogFooter>
            </div>
          )
        ) : (
          <TwoFactorForm ui={ui} onVerified={refresh} onCancel={close} />
        )}
      </DialogContent>
    </Dialog>
  )
}

export function HotpTokenRow({
  view,
  id,
  label,
  createdAt,
  verified,
}: {
  view: EnrollmentView
  id: string
  label: string
  createdAt: string
  verified: boolean
}) {
  const queryClient = useQueryClient()
  const [verifyOpen, setVerifyOpen] = useState(false)
  const [code, setCode] = useState('')
  const [verifyError, setVerifyError] = useState<string | null>(null)
  const [confirmRemove, setConfirmRemove] = useState(false)
  // Removing a token needs the same reverification as adding one; once it is done, the confirmation shows.
  const removeOpen = confirmRemove && !view.verification.required
  const reverifyOpen = confirmRemove && view.verification.required
  const verify = useMutation({
    mutationFn: () => apiFetch('/api/mfa/hotp/verify', { method: 'POST', body: JSON.stringify({ tokenId: id, code }) }),
    onSuccess: () => {
      toast.success('토큰을 인증했어요.')
      setVerifyOpen(false)
      setCode('')
      setVerifyError(null)
      return queryClient.invalidateQueries({ queryKey: enrollmentKey })
    },
    onError: (cause) => setVerifyError(message(cause, '코드가 올바르지 않아요. 토큰의 새 코드를 입력하세요.')),
  })
  const remove = useMutation({
    mutationFn: () => apiFetch(`/api/mfa/hotp/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast.success('토큰을 삭제했어요.')
      return queryClient.invalidateQueries({ queryKey: enrollmentKey })
    },
    onError: (cause: unknown) =>
      toast.error(cause instanceof ApiError ? cause.message : '토큰을 삭제하지 못했어요.'),
    onSettled: () => setConfirmRemove(false),
  })

  return (
    <>
      <SubRow
        title={label}
        hint={
          <span title={formatDateTime(createdAt)}>
            {verified ? `${formatDay(createdAt)} 등록` : <span className="text-warn-text">아직 확인하지 않았어요</span>}
          </span>
        }
        actions={
          <>
            {!verified ? (
              <Button variant="outline" size="sm" className="max-md:min-h-10" onClick={() => setVerifyOpen(true)}>
                확인하기
              </Button>
            ) : null}
            <RowMenu label={label} disabled={remove.isPending}>
              <DropdownMenuItem variant="destructive" onSelect={() => setConfirmRemove(true)}>
                삭제
              </DropdownMenuItem>
            </RowMenu>
          </>
        }
      />
      <VerificationDialog
        view={view}
        open={reverifyOpen}
        onClose={() => setConfirmRemove(false)}
      />
      <ConfirmDialog
        open={removeOpen}
        title="이 보안 토큰을 삭제할까요?"
        description="삭제하면 이 토큰의 코드로는 더 이상 2차 인증을 할 수 없고, 되돌릴 수 없어요."
        details={[{ label: '이름', value: label }, { label: '등록일', value: formatDateTime(createdAt) }, { label: '상태', value: verified ? '인증됨' : '확인 대기' }]}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => remove.mutate()}
        onCancel={() => setConfirmRemove(false)}
      />
      <Dialog open={verifyOpen} onOpenChange={(next) => !next && !verify.isPending && setVerifyOpen(false)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader><DialogTitle>보안 토큰 확인</DialogTitle><DialogDescription>토큰의 새 코드를 입력하세요.</DialogDescription></DialogHeader>
          <Field data-invalid={verifyError ? true : undefined}>
            <FieldLabel htmlFor={`hotp-verify-${id}`}>인증 코드</FieldLabel>
            <CodeInput id={`hotp-verify-${id}`} value={code} onChange={(value) => { setCode(value); setVerifyError(null) }} />
            {verifyError ? <FieldError>{verifyError}</FieldError> : null}
          </Field>
          <DialogFooter><Button disabled={verify.isPending || code.length !== 6} onClick={() => verify.mutate()}>{verify.isPending ? <Spinner data-icon="inline-start" /> : null}확인</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** Account password, asked only when the server says the account still holds one. */
function PasswordField({
  view,
  value,
  onChange,
}: {
  view: EnrollmentView
  value: string
  onChange: (value: string) => void
}) {
  if (!view.passwordRequired) return null
  return (
    <Field>
      <FieldLabel htmlFor="mfa-password">{view.passwordLabel}</FieldLabel>
      <Input
        id="mfa-password"
        type="password"
        autoComplete="current-password"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </Field>
  )
}

function CodeInput({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  return (
    <InputOTP id={id} maxLength={6} value={value} onChange={onChange} autoComplete="one-time-code" inputMode="numeric" pattern="^[0-9]*$">
      <InputOTPGroup>
        {Array.from({ length: 6 }, (_, index) => (
          <InputOTPSlot key={index} index={index} />
        ))}
      </InputOTPGroup>
    </InputOTP>
  )
}

function CopyButton({ text, label, className }: { text: string; label: string; className?: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      className={className}
      onClick={async () => {
        await navigator.clipboard.writeText(text).catch(() => undefined)
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      }}
    >
      {copied ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
      {label}
    </Button>
  )
}

function BackupCodes({ view, codes }: { view: EnrollmentView; codes: string[] }) {
  const { data: session } = useQuery(sessionQuery)
  const sheet = () => ({ codes, account: session?.user.email ?? null, madeAt: formatDateTime(new Date().toISOString()) })
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <p className="text-sm font-semibold text-ink">{view.labels.backupTitle}</p>
        <p className="text-[13px] text-ink-2">코드는 한 번씩만 쓸 수 있고, 이 창을 닫으면 다시 볼 수 없어요.</p>
      </div>
      <ul className="grid grid-cols-2 gap-2 rounded-md border bg-tint px-3.5 py-3 font-mono text-[13px]">
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      {/* The window cannot be opened again: a file is the sure way to keep them. */}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" className="max-md:min-h-10" onClick={() => saveText(sheet())}>
          <DownloadIcon data-icon="inline-start" />
          TXT 저장
        </Button>
        <Button type="button" variant="outline" size="sm" className="max-md:min-h-10" onClick={() => savePdf(sheet()).catch(() => toast.error('PDF를 만들지 못했어요. TXT로 저장해 주세요.'))}>
          <DownloadIcon data-icon="inline-start" />
          PDF 저장
        </Button>
        <CopyButton text={codes.join('\n')} label={view.labels.copy} className="max-md:min-h-10" />
      </div>
    </div>
  )
}

function useRefresh() {
  const queryClient = useQueryClient()
  return async () => {
    await queryClient.invalidateQueries({ queryKey: enrollmentKey })
    await queryClient.invalidateQueries({ queryKey: ['step-up'] })
  }
}

function TotpDialog({ view, open, onConfirmed, onClose }: { view: EnrollmentView; open: boolean; onConfirmed: () => void; onClose: () => void }) {
  const refresh = useRefresh()
  const [password, setPassword] = useState('')
  const [setup, setSetup] = useState<{ uri: string; secret: string; codes: string[] } | null>(null)
  const [code, setCode] = useState('')
  const [finished, setFinished] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function close() {
    setPassword('')
    setSetup(null)
    setCode('')
    setFinished(false)
    setError(null)
    onClose()
  }

  async function start(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    const result = await authClient.twoFactor.enable({
      ...(view.passwordRequired ? { password } : {}),
    } as { password: string })
    setPending(false)
    const enrolled = result.data
    if (result.error || !enrolled || enrolled.method !== 'totp') {
      setError(message(result.error, '인증 앱 등록을 시작하지 못했어요.'))
      if (result.error?.status === 403) await refresh()
      return
    }
    const secret = new URL(enrolled.totpURI).searchParams.get('secret') ?? ''
    setSetup({ uri: enrolled.totpURI, secret, codes: enrolled.backupCodes })
  }

  async function confirm(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    const result = await authClient.twoFactor.verifyTotp({ code })
    setPending(false)
    if (result.error) {
      setError(message(result.error, '코드가 올바르지 않아요. 앱에 표시된 최신 코드를 입력하세요.'))
      setCode('')
      return
    }
    setFinished(true)
    onConfirmed()
    await refresh()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !pending && close()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>인증 앱 등록</DialogTitle>
          <DialogDescription>
            {finished ? '등록을 마쳤어요.' : setup ? view.labels.totpScan : '인증 앱을 쓰려면 먼저 등록을 시작하세요.'}
          </DialogDescription>
        </DialogHeader>

        {finished && setup ? (
          <BackupCodes view={view} codes={setup.codes} />
        ) : setup ? (
          <form id="mfa-totp-confirm" onSubmit={confirm} noValidate>
            <FieldGroup>
              <div className="flex justify-center rounded-md border bg-white p-4">
                <QRCodeSVG value={setup.uri} size={168} />
              </div>
              <Field>
                <FieldLabel>{view.labels.totpManual}</FieldLabel>
                <CopyValue label={view.labels.totpManual} value={setup.secret} />
              </Field>
              <Field data-invalid={error ? true : undefined}>
                <FieldLabel htmlFor="mfa-totp-code">{view.labels.totpVerify}</FieldLabel>
                <CodeInput id="mfa-totp-code" value={code} onChange={setCode} />
                {error ? <FieldError>{error}</FieldError> : null}
              </Field>
            </FieldGroup>
          </form>
        ) : (
          <form id="mfa-totp-start" onSubmit={start} noValidate>
            <FieldGroup>
              <PasswordField view={view} value={password} onChange={setPassword} />
              {error ? <FieldError>{error}</FieldError> : null}
            </FieldGroup>
          </form>
        )}

        <DialogFooter>
          {finished ? (
            <DoneButton onClick={close}>{view.labels.done}</DoneButton>
          ) : setup ? (
            <Button type="submit" form="mfa-totp-confirm" disabled={pending || code.length !== 6}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              {view.labels.verify}
            </Button>
          ) : (
            <Button type="submit" form="mfa-totp-start" disabled={pending || (view.passwordRequired && !password)}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              시작
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function OtpDialog({ view, open, onClose }: { view: EnrollmentView; open: boolean; onClose: () => void }) {
  const refresh = useRefresh()
  const [password, setPassword] = useState('')
  const [step, setStep] = useState<1 | 2>(1)
  const [code, setCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function start(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/otp/start', { method: 'POST' })
      setCode('')
      setStep(2)
    } catch (cause) {
      setError(message(cause instanceof ApiError ? cause : null, '인증 코드를 보내지 못했어요.'))
      if (cause instanceof ApiError && cause.status === 403) await refresh()
    } finally {
      setPending(false)
    }
  }

  async function confirm(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/otp/confirm', { method: 'POST', body: JSON.stringify({ code, ...(view.passwordRequired ? { password } : {}) }) })
      toast.success('일회용 코드를 켰어요.')
      setPassword('')
      setCode('')
      await refresh()
      onClose()
    } catch (cause) {
      const error = cause instanceof ApiError ? cause : null
      const reason = (error?.body as { reason?: string } | null)?.reason
      if (reason === 'restart') setStep(1)
      if (reason === 'password') setPassword('')
      else if (error?.status === 400 || reason === 'restart') setCode('')
      setError(message(error, error?.status === 400 ? '최신 인증 코드를 확인하세요.' : '일회용 코드를 켜지 못했어요.'))
    } finally {
      setPending(false)
    }
  }

  function close() {
    setPassword('')
    setCode('')
    setStep(1)
    setError(null)
    onClose()
  }

  /*
   * Starting delivery does not enable the method; only a successful final
   * code check does.
   */

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !pending && close()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>일회용 코드 켜기</DialogTitle>
          <DialogDescription>{view.methods.find((method) => method.key === 'otp')?.signIn?.description}</DialogDescription>
        </DialogHeader>
        <form id="mfa-otp" onSubmit={step === 1 ? start : confirm} noValidate>
          <FieldGroup>
            <PasswordField view={view} value={password} onChange={setPassword} />
            {step === 2 ? <>
              <p className="text-sm text-ink-2">{view.labels.otpDestination}로 코드를 보냈어요. 10분 안에 입력하세요.</p>
              <Field data-invalid={error ? true : undefined}>
                <FieldLabel htmlFor="mfa-otp-code">인증 코드</FieldLabel>
                <CodeInput id="mfa-otp-code" value={code} onChange={setCode} />
              </Field>
            </> : null}
            {error ? <FieldError>{error}</FieldError> : null}
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="submit" form="mfa-otp" disabled={pending || (view.passwordRequired && !password) || (step === 2 && code.length !== 6)}>
            {pending ? <Spinner data-icon="inline-start" /> : null}
            {step === 1 ? '인증 코드 받기' : '확인'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function HotpDialog({ view, open, onConfirmed, onClose }: { view: EnrollmentView; open: boolean; onConfirmed: () => void; onClose: () => void }) {
  const refresh = useRefresh()
  const [label, setLabel] = useState('')
  const [token, setToken] = useState<{ secret: string; tokenId: string } | null>(null)
  const [code, setCode] = useState('')
  const [done, setDone] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function close() {
    setLabel('')
    setToken(null)
    setCode('')
    setDone(false)
    setError(null)
    onClose()
  }

  async function create(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      const result = await apiFetch<{ secretBase32: string; tokenId: string }>('/api/mfa/hotp/enroll', {
        method: 'POST',
        body: JSON.stringify({ label: label.trim() }),
      })
      setToken({ secret: result.secretBase32, tokenId: result.tokenId })
      await refresh()
    } catch (cause) {
      setError('토큰을 등록하지 못했어요.')
      if (cause instanceof ApiError && cause.status === 403) await refresh()
    } finally {
      setPending(false)
    }
  }

  async function confirm(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/hotp/verify', { method: 'POST', body: JSON.stringify({ code, tokenId: token!.tokenId }) })
      setDone(true)
      onConfirmed()
      await refresh()
    } catch (cause) {
      setError(message(cause instanceof ApiError ? cause : null, '코드가 올바르지 않아요. 토큰의 새 코드를 입력하세요.'))
      setCode('')
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !pending && close()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>보안 토큰 추가</DialogTitle>
          <DialogDescription>
            {done ? '토큰을 확인했어요.' : token ? '토큰 키를 토큰에 등록한 뒤, 토큰이 보여주는 코드를 입력하세요.' : '버튼을 누르면 6자리 코드를 보여주는 작은 기기를 등록해요.'}
          </DialogDescription>
        </DialogHeader>

        {done ? null : token ? (
          <form id="mfa-hotp-confirm" onSubmit={confirm} noValidate>
            <FieldGroup>
              <Field>
                <FieldLabel>{view.labels.hotpSecret}</FieldLabel>
                <CopyValue label={view.labels.hotpSecret} value={token.secret} />
                <FieldDescription>이 키는 지금만 볼 수 있어요.</FieldDescription>
              </Field>
              <Field data-invalid={error ? true : undefined}>
                <FieldLabel htmlFor="mfa-hotp-code">{view.labels.hotpVerify}</FieldLabel>
                <CodeInput id="mfa-hotp-code" value={code} onChange={setCode} />
                {error ? <FieldError>{error}</FieldError> : null}
              </Field>
            </FieldGroup>
          </form>
        ) : (
          <form id="mfa-hotp-create" onSubmit={create} noValidate>
            <FieldGroup>
              <Field data-invalid={error ? true : undefined}>
                <FieldLabel htmlFor="mfa-hotp-label">{view.labels.hotpName}</FieldLabel>
                <Input id="mfa-hotp-label" maxLength={64} value={label} onChange={(event) => setLabel(event.target.value)} />
                {error ? <FieldError>{error}</FieldError> : null}
              </Field>
            </FieldGroup>
          </form>
        )}

        <DialogFooter>
          {done ? (
            <DoneButton onClick={close}>{view.labels.done}</DoneButton>
          ) : token ? (
            <Button type="submit" form="mfa-hotp-confirm" disabled={pending || code.length !== 6}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              {view.labels.verify}
            </Button>
          ) : (
            <Button type="submit" form="mfa-hotp-create" disabled={pending || !label.trim()}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              {view.labels.add}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function BackupDialog({ view, open, onClose }: { view: EnrollmentView; open: boolean; onClose: () => void }) {
  const [password, setPassword] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function close() {
    setPassword('')
    setCodes(null)
    setError(null)
    onClose()
  }

  async function generate(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    const result = await authClient.twoFactor.generateBackupCodes({
      ...(view.passwordRequired ? { password } : {}),
    } as { password: string })
    setPending(false)
    if (result.error || !result.data?.backupCodes) {
      setError(message(result.error, '백업 코드를 만들지 못했어요.'))
      return
    }
    setCodes(result.data.backupCodes)
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !pending && close()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{view.backupCodes.label}</DialogTitle>
          <DialogDescription>휴대폰을 잃어버렸을 때 한 번씩 쓰는 코드예요. 새로 받으면 이전 코드는 못 써요.</DialogDescription>
        </DialogHeader>
        {codes ? (
          <BackupCodes view={view} codes={codes} />
        ) : (
          <form id="mfa-backup" onSubmit={generate} noValidate>
            <FieldGroup>
              <PasswordField view={view} value={password} onChange={setPassword} />
              {error ? <FieldError>{error}</FieldError> : null}
            </FieldGroup>
          </form>
        )}
        <DialogFooter>
          {codes ? (
            <DoneButton onClick={close}>{view.labels.done}</DoneButton>
          ) : (
            <Button type="submit" form="mfa-backup" disabled={pending || (view.passwordRequired && !password)}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              새로 받기
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function DisableDialog({ view, open, onClose }: { view: EnrollmentView; open: boolean; onClose: () => void }) {
  const refresh = useRefresh()
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function disable(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    const result = await authClient.twoFactor.disable({
      ...(view.passwordRequired ? { password } : {}),
    } as { password: string })
    setPending(false)
    if (result.error) {
      setError(message(result.error, '끄지 못했어요.'))
      return
    }
    toast.success('2차 인증을 껐어요.')
    setPassword('')
    await refresh()
    onClose()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !pending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{view.disable.label}</DialogTitle>
          <DialogDescription>인증 앱, 일회용 코드, 백업 코드가 모두 꺼져요. 보안 토큰은 따로 삭제해요.</DialogDescription>
        </DialogHeader>
        <form id="mfa-disable" onSubmit={disable} noValidate>
          <FieldGroup>
            <PasswordField view={view} value={password} onChange={setPassword} />
            {error ? <FieldError>{error}</FieldError> : null}
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={pending}>
            취소
          </Button>
          <Button type="submit" form="mfa-disable" variant="destructive" disabled={pending || (view.passwordRequired && !password)}>
            {pending ? <Spinner data-icon="inline-start" /> : null}
            끄기
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
