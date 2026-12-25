import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useRef, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { needsReverification, useReverification } from '@/features/security/reverify'
import { apiFetch, ApiError } from '@/lib/api'
import { myProfileQuery, type MyProfile } from '@/lib/me'
import { enrollmentKey } from '@/lib/mfa'
import { failureText, reasonOf, retryOf, waitText } from './account-text'
import { CodeField } from './code-field'
import { useCountdown } from './use-countdown'
import { useIdentityProof } from './use-identity-proof'

type Step = 'number' | 'prove' | 'code' | 'remove'

/**
 * Every change to the phone in one place. A new number is stored only once the code texted to it is typed, so the
 * old one stays until then; `prove` confirms the number already on file, also when an administrator keeps it.
 */
export function PhoneDialog({ me, mode, open, onClose }: { me: MyProfile; mode: 'change' | 'prove'; open: boolean; onClose: () => void }) {
  const queryClient = useQueryClient()
  // A new number needs the account proven again, as for the e-mail; the number on file and removing it, the check of adding a factor.
  const reverify = useReverification()
  const current = me.phoneNumber
  const [step, setStep] = useState<Step>(mode === 'prove' ? 'prove' : 'number')
  const [number, setNumber] = useState('')
  const [target, setTarget] = useState(mode === 'prove' ? (current ?? '') : '')
  const [code, setCode] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const proof = useIdentityProof(() => setFailure('본인 확인을 마쳐야 바꿀 수 있어요. 패스키로만 로그인하는 계정은 패스키로 다시 로그인한 뒤 10분 안에 바꿔 주세요.'))
  const [locked, setLocked] = useState(false)
  const [resendWait, waitToSend] = useCountdown()
  const [lockWait, holdFor] = useCountdown()
  const [heldBack, setHeldBack] = useState(false)
  const sentTo = useRef<string | null>(null)

  // Proving the number on file names no number; anything else is a replacement.
  const named = (phone: string) => (phone === current && !me.phoneVerified ? {} : { phoneNumber: phone })
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey }),
      queryClient.invalidateQueries({ queryKey: enrollmentKey }),
      queryClient.invalidateQueries({ queryKey: ['me', 'security-state'] }),
    ])

  function refused(error: unknown) {
    if (error instanceof ApiError && error.codeLocked) {
      setLocked(true)
      setFailure(null)
      holdFor(retryOf(error))
      return
    }
    const reason = reasonOf(error)
    if (reason === 'field_locked') void queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
    setFailure(failureText(error, 'phone'))
  }

  /** True when a check took over and will run `retry` once it is passed. */
  async function prove(error: unknown, replacing: boolean, retry: () => void) {
    if (!needsReverification(error)) return false
    setFailure(null)
    if (!replacing) await reverify.ask(retry)
    else if (!(await proof.ask(retry))) setFailure(failureText(error, 'phone'))
    return true
  }

  const send = useMutation({
    mutationFn: (phone: string) => apiFetch('/api/me/phone/send-code', { method: 'POST', body: JSON.stringify(named(phone)) }),
    onSuccess: (_data, phone) => {
      sentTo.current = phone
      setTarget(phone)
      setStep('code')
      setCode('')
      setFailure(null)
      setLocked(false)
      setHeldBack(false)
      waitToSend(60)
    },
    onError: async (error, phone) => {
      if (await prove(error, 'phoneNumber' in named(phone), () => send.mutate(phone))) return
      const reason = reasonOf(error)
      setTarget(phone)
      if (reason === 'too_soon' || reason === 'too_many') waitToSend(retryOf(error))
      // The code sent a moment ago still works: straight to it, or offered when this dialog did not send it.
      setHeldBack(reason === 'too_soon')
      if (reason === 'too_soon' && sentTo.current === phone) setStep('code')
      refused(error)
    },
  })

  const verify = useMutation({
    mutationFn: () => apiFetch('/api/me/phone/verify', { method: 'POST', body: JSON.stringify({ code, ...named(target) }) }),
    onSuccess: async () => {
      toast.success(target === current ? '휴대폰 번호를 확인했어요.' : current ? '휴대폰 번호를 바꿨어요.' : '휴대폰 번호를 등록했어요.')
      await refresh()
      onClose()
    },
    onError: async (error) => {
      if (await prove(error, 'phoneNumber' in named(target), () => verify.mutate())) return
      setCode('')
      const reason = reasonOf(error)
      if (reason === 'phone_conflict') setStep(mode === 'prove' ? 'prove' : 'number')
      if (reason === 'rate_limited') holdFor(retryOf(error))
      refused(error)
    },
  })

  const remove = useMutation({
    mutationFn: () => apiFetch('/api/me/profile', { method: 'PUT', body: JSON.stringify({ phoneNumber: null }) }),
    onSuccess: async () => {
      toast.success('휴대폰 번호를 지웠어요.')
      await refresh()
      onClose()
    },
    onError: async (error) => {
      if (await prove(error, false, () => remove.mutate())) return
      refused(error)
    },
  })

  const busy = send.isPending || verify.isPending || remove.isPending
  const lockText = locked && lockWait > 0 ? `코드를 여러 번 잘못 입력해 잠겼어요. ${waitText(lockWait)} 뒤에 다시 시도하세요.` : null
  const problem = lockText ?? failure
  const held = lockWait > 0

  function go(next: Step) {
    setStep(next)
    setFailure(null)
    setCode('')
    setHeldBack(false)
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (busy) return
    setFailure(null)
    if (step === 'remove') return remove.mutate()
    if (step === 'code') {
      if (code.length === 6 && !held) verify.mutate()
      return
    }
    if (resendWait > 0 || held) return
    if (step === 'prove') return send.mutate(target)
    const phone = number.replace(/[\s-]/g, '')
    if (!/^010\d{8}$/.test(phone)) return setFailure('010으로 시작하는 휴대폰 번호 11자리를 입력하세요.')
    if (phone === current && me.phoneVerified) return setFailure('지금 쓰는 번호예요.')
    send.mutate(phone)
  }

  const title = step === 'remove' ? '휴대폰 번호 지우기' : mode === 'prove' || (step === 'code' && target === current) ? '휴대폰 번호 확인' : current ? '휴대폰 번호 바꾸기' : '휴대폰 번호 등록'
  const description =
    step === 'remove'
      ? `${current} 번호를 지우면 이 번호로는 인증 코드를 받을 수 없어요.`
      : step === 'prove'
        ? `${target} 번호로 6자리 코드를 문자로 보내요. 확인하면 2차 인증 코드를 문자로 받을 수 있어요.`
        : step === 'code'
          ? `${target} 번호로 보낸 6자리 코드를 입력하세요. 코드는 10분 동안 쓸 수 있어요.${current && target !== current ? ` 확인하기 전까지 지금 번호(${current})는 그대로예요.` : ''}`
          : !me.smsAvailable
            ? '지금은 문자를 보낼 수 없어서 새 번호를 등록할 수 없어요. 관리자에게 문의하세요.'
            : current
              ? `새 번호로 문자 코드를 보내 확인한 뒤에 바뀌어요. 그때까지 지금 번호(${current})는 그대로예요.`
              : '문자로 받은 코드를 확인하면 번호가 등록돼요.'
  // A long wait (a daily cap) is said once in the message, not counted down on the button.
  const sendLabel = resendWait > 0 && resendWait <= 600 ? `코드 받기 (${waitText(resendWait)})` : '코드 받기'
  const offerCode = heldBack && (step === 'number' || step === 'prove')

  return (
    <>
      {reverify.dialog}
      {proof.dialog}
      <Dialog open={open} onOpenChange={(next) => !next && !busy && onClose()}>
        <DialogContent className="sm:max-w-md">
          <form noValidate onSubmit={submit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>{title}</DialogTitle>
              <DialogDescription className="break-keep">{description}</DialogDescription>
            </DialogHeader>
            {step === 'number' && me.smsAvailable ? (
              <Field data-invalid={problem ? true : undefined}>
                <FieldLabel htmlFor="my-phone">{current ? '새 휴대폰 번호' : '휴대폰 번호'}</FieldLabel>
                <Input id="my-phone" autoFocus inputMode="tel" autoComplete="tel-national" placeholder="01012345678" aria-invalid={problem ? true : undefined} value={number} onChange={(event) => setNumber(event.target.value)} />
                {problem ? <FieldError>{problem}</FieldError> : null}
                <FieldDescription>010으로 시작하는 11자리예요.</FieldDescription>
              </Field>
            ) : null}
            {step === 'code' ? (
              <CodeField id="my-phone-code" value={code} onChange={setCode} error={problem} disabled={held} wait={Math.max(resendWait, lockWait)} sending={send.isPending} onResend={() => send.mutate(target)} />
            ) : null}
            {problem && step !== 'code' && !(step === 'number' && me.smsAvailable) ? (
              <Alert variant="destructive">
                <AlertDescription>{problem}</AlertDescription>
              </Alert>
            ) : null}
            {offerCode ? (
              <Button type="button" variant="link" className="h-auto min-h-6 w-fit px-0 text-[13px] underline! underline-offset-4 max-md:min-h-10" onClick={() => go('code')}>
                이미 받은 코드 입력하기
              </Button>
            ) : null}
            <DialogFooter>
              {step === 'number' && current ? (
                <Button type="button" variant="destructive-ghost" className="sm:mr-auto" disabled={busy} onClick={() => go('remove')}>
                  번호 지우기
                </Button>
              ) : null}
              {step === 'remove' || (step === 'code' && mode === 'change') ? (
                <Button type="button" variant="outline" disabled={busy} onClick={() => go('number')}>
                  {step === 'code' ? '번호 다시 입력' : '이전'}
                </Button>
              ) : (
                <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
                  닫기
                </Button>
              )}
              {step === 'remove' ? (
                <Button type="submit" variant="destructive" disabled={busy}>
                  {remove.isPending ? <Spinner data-icon="inline-start" /> : null}
                  지우기
                </Button>
              ) : step === 'code' ? (
                <Button type="submit" disabled={busy || held || code.length !== 6}>
                  {verify.isPending ? <Spinner data-icon="inline-start" /> : null}
                  확인
                </Button>
              ) : step === 'prove' || me.smsAvailable ? (
                <Button type="submit" className="tabular-nums" disabled={busy || held || resendWait > 0}>
                  {send.isPending ? <Spinner data-icon="inline-start" /> : null}
                  {sendLabel}
                </Button>
              ) : null}
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
