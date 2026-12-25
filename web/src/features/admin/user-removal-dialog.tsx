import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useRouterState } from '@tanstack/react-router'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import { Spinner } from '@/components/ui/spinner'
import { TwoFactorForm } from '@/features/auth/two-factor-form'
import { ApiError, apiFetch } from '@/lib/api'
import type { StepUpUi } from '@/lib/step-up'
import type { ManagedUser } from './user-actions'

type Asked = { mode: 'existing' | 'email'; ui: StepUpUi }
type Stage =
  | { kind: 'asking' }
  | { kind: 'refused'; text: string }
  | { kind: 'verify'; asked: Asked }
  | { kind: 'deleting' }
  /** The check ran out or was used: a new asking starts it again. */
  | { kind: 'expired' }
  | { kind: 'failed'; text: string }

const korean = (cause: unknown, fallback: string) => (cause instanceof Error && /[가-힣]/.test(cause.message) ? cause.message : fallback)

/**
 * 유저 삭제, in one popup: the server is asked first (it may refuse: oneself, the last administrator, ...), then the
 * administrator proves themselves once more, and that proof is the confirmation: the user is deleted right after.
 * One asking allows one deletion, so a check that ran out starts again with a new asking.
 */
export function UserRemovalDialog({ user, open, onClose }: { user: ManagedUser; open: boolean; onClose: () => void }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  const [stage, setStage] = useState<Stage>({ kind: 'asking' })

  const ask = useMutation({
    mutationFn: () => apiFetch<Asked>(`/api/admin/users/${encodeURIComponent(user.id)}/removal`, { method: 'POST', body: '{}' }),
    onMutate: () => setStage({ kind: 'asking' }),
    onSuccess: (asked) => setStage({ kind: 'verify', asked }),
    onError: (cause) => setStage({ kind: 'refused', text: korean(cause, '지금은 삭제를 시작할 수 없어요. 잠시 후 다시 시도해 주세요.') }),
  })
  const { mutate: start } = ask

  useEffect(() => {
    if (open) start()
  }, [open, start])

  const remove = useMutation({
    mutationFn: () => apiFetch<{ removed: true; appsNotTold: string[] }>(`/api/admin/users/${encodeURIComponent(user.id)}`, { method: 'DELETE' }),
    onMutate: () => setStage({ kind: 'deleting' }),
    onSuccess: async ({ appsNotTold }) => {
      if (appsNotTold.length) {
        toast.warning(`${user.name || user.email} 유저를 삭제했어요.`, {
          description: `${appsNotTold.join(', ')}에는 로그아웃을 알리지 못했어요. 그 앱에서 직접 로그아웃시켜 주세요.`,
          duration: 10000,
        })
      } else toast.success(`${user.name || user.email} 유저를 삭제했어요.`)
      onClose()
      // Off the deleted user's page first, so it does not ask for them again.
      if (pathname.startsWith(`/admin/users/${user.id}`)) await navigate({ to: '/admin/users', replace: true })
      queryClient.removeQueries({ predicate: (query) => query.queryKey.includes(user.id) })
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
    },
    onError: (cause) => {
      if (cause instanceof ApiError && cause.status === 403 && (cause.body as { code?: unknown } | null)?.code === 'verification_required') setStage({ kind: 'expired' })
      else setStage({ kind: 'failed', text: korean(cause, '삭제하지 못했어요. 잠시 후 다시 시도해 주세요.') })
    },
  })

  const deleting = stage.kind === 'deleting'
  const asked = stage.kind === 'verify' ? stage.asked : null

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !deleting && onClose()}>
      <DialogContent className="sm:max-w-md" showCloseButton={!deleting}>
        <DialogHeader>
          <DialogTitle>유저 삭제</DialogTitle>
          <DialogDescription>
            {asked ? '본인 확인을 마치면 바로 삭제돼요. 되돌릴 수 없어요.' : '삭제하면 되돌릴 수 없어요.'}
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          <div className="min-w-0 rounded-md border bg-tint px-3.5 py-3">
            <p className="truncate text-sm font-medium text-ink">{user.name || user.email}</p>
            {user.name ? <p className="truncate text-[13px] text-ink-2">{user.email}</p> : null}
          </div>
          <ul className="flex list-disc flex-col gap-1 pl-5 text-sm leading-[1.55] text-ink-2 break-keep marker:text-ink-3">
            <li>계정과 로그인 방법, 기기, 세션, 권한이 모두 지워져요.</li>
            <li>이 유저가 등록한 앱은 내 계정으로 넘어와요.</li>
            <li>감사 로그는 그대로 남아요.</li>
          </ul>
        </div>

        {stage.kind === 'asking' ? (
          <div className="flex justify-center py-4" role="status" aria-label="확인하고 있어요">
            <Spinner />
          </div>
        ) : stage.kind === 'refused' || stage.kind === 'failed' ? (
          <>
            <Alert variant="destructive">
              <AlertDescription>{stage.text}</AlertDescription>
            </Alert>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>닫기</Button>
            </DialogFooter>
          </>
        ) : stage.kind === 'expired' ? (
          <>
            <Alert>
              <AlertDescription>본인 확인 시간이 지났어요. 다시 시작하면 한 번 더 확인해요.</AlertDescription>
            </Alert>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>닫기</Button>
              <Button onClick={() => start()}>다시 시작</Button>
            </DialogFooter>
          </>
        ) : stage.kind === 'deleting' ? (
          <div className="flex items-center justify-center gap-2 py-4 text-sm text-ink-2" role="status">
            <Spinner />
            삭제하고 있어요.
          </div>
        ) : asked?.mode === 'email' ? (
          <EmailCheck onVerified={() => remove.mutate()} onCancel={onClose} />
        ) : asked ? (
          <TwoFactorForm ui={{ ...asked.ui, submit: { label: '확인하고 삭제' } }} onVerified={() => remove.mutate()} onCancel={onClose} />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

/** An administrator with no second factor yet proves with a one-time code sent to their own account. */
function EmailCheck({ onVerified, onCancel }: { onVerified: () => void; onCancel: () => void }) {
  const [sent, setSent] = useState(false)
  const [code, setCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function send() {
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/gate/code/start', { method: 'POST' })
      setCode('')
      setSent(true)
    } catch (cause) {
      setError(korean(cause, '코드를 보내지 못했어요. 잠시 후 다시 시도해 주세요.'))
    }
    setPending(false)
  }

  async function confirm(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      await apiFetch('/api/mfa/gate/code/confirm', { method: 'POST', body: JSON.stringify({ code }) })
    } catch (cause) {
      setPending(false)
      setError(korean(cause, '코드를 확인하지 못했어요.'))
      return
    }
    onVerified()
  }

  if (!sent) {
    return (
      <div className="flex flex-col gap-4">
        <p className="text-sm text-ink-2 break-keep">등록한 2차 인증 수단이 없어서 내 계정으로 확인 코드를 보내요.</p>
        {error ? <FieldError>{error}</FieldError> : null}
        <DialogFooter>
          <Button variant="outline" onClick={onCancel}>취소</Button>
          <Button disabled={pending} onClick={send}>
            {pending ? <Spinner data-icon="inline-start" /> : null}
            코드 보내기
          </Button>
        </DialogFooter>
      </div>
    )
  }
  return (
    <form onSubmit={confirm} className="flex flex-col gap-4">
      <Field data-invalid={error ? true : undefined}>
        <FieldLabel htmlFor="user-removal-code">확인 코드</FieldLabel>
        <InputOTP id="user-removal-code" maxLength={6} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" pattern="^[0-9]*$">
          <InputOTPGroup>
            {Array.from({ length: 6 }, (_, index) => (
              <InputOTPSlot key={index} index={index} />
            ))}
          </InputOTPGroup>
        </InputOTP>
        {error ? <FieldError>{error}</FieldError> : <FieldDescription>받은 6자리 코드를 10분 안에 입력해 주세요.</FieldDescription>}
      </Field>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={pending} onClick={send}>다시 보내기</Button>
        <Button type="submit" variant="destructive" disabled={pending || code.length !== 6}>
          {pending ? <Spinner data-icon="inline-start" /> : null}
          확인하고 삭제
        </Button>
      </DialogFooter>
    </form>
  )
}
