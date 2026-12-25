import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { needsReverification } from '@/features/security/reverify'
import { ApiError, apiFetch } from '@/lib/api'
import { myProfileQuery, type MyProfile } from '@/lib/me'
import { sessionQuery } from '@/lib/queries'
import { failureText, reasonOf, retryOf, USERNAME_RULES, usernameProblem, waitText } from './account-text'
import { CodeField } from './code-field'
import { useCountdown } from './use-countdown'
import { useIdentityProof } from './use-identity-proof'

const UNPROVEN = '본인 확인을 마쳐야 바꿀 수 있어요. 패스키로만 로그인하는 계정은 패스키로 다시 로그인한 뒤 10분 안에 바꿔 주세요.'

/** What both changes do with a refusal, and how the rest of the app learns of a saved one. */
function useIdentityChange() {
  const queryClient = useQueryClient()
  const [failure, setFailure] = useState<string | null>(null)
  const proof = useIdentityProof(() => setFailure(UNPROVEN))

  /** True when the password check took over and will retry. */
  async function prove(error: unknown, retry: () => void) {
    if (!needsReverification(error)) return false
    setFailure(null)
    if (!(await proof.ask(retry))) setFailure(failureText(error, 'email'))
    return true
  }
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey }),
      queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey }),
    ])
  const stale = (error: unknown) => {
    const reason = reasonOf(error)
    if (reason === 'field_locked' || reason === 'stale') void queryClient.invalidateQueries({ queryKey: myProfileQuery.queryKey })
  }
  return { failure, setFailure, prove, refresh, stale, dialog: proof.dialog }
}

/** A new address is saved once the code mailed to it is typed. */
export function EmailDialog({ me, open, onClose }: { me: MyProfile; open: boolean; onClose: () => void }) {
  const { failure, setFailure, prove, refresh, stale, dialog } = useIdentityChange()
  const [step, setStep] = useState<'email' | 'code'>('email')
  const [email, setEmail] = useState('')
  const [code, setCode] = useState('')
  const [locked, setLocked] = useState(false)
  const [resendWait, waitToSend] = useCountdown()
  const [lockWait, holdFor] = useCountdown()
  const [heldBack, setHeldBack] = useState(false)
  // The address the code on the way was asked for.
  const [sentTo, setSentTo] = useState<string | null>(null)
  const address = email.trim().toLowerCase()

  function refused(error: unknown) {
    if (error instanceof ApiError && error.codeLocked) {
      setLocked(true)
      setFailure(null)
      holdFor(retryOf(error))
      return
    }
    stale(error)
    setFailure(failureText(error, 'email'))
  }

  const send = useMutation({
    mutationFn: (to: string) => apiFetch('/api/me/email/send-code', { method: 'POST', body: JSON.stringify({ email: to }) }),
    onSuccess: (_data, to) => {
      setSentTo(to)
      setStep('code')
      setCode('')
      setFailure(null)
      setLocked(false)
      setHeldBack(false)
      waitToSend(60)
    },
    onError: async (error, to) => {
      if (await prove(error, () => send.mutate(to))) return
      const reason = reasonOf(error)
      if (reason === 'too_soon' || reason === 'too_many') waitToSend(retryOf(error))
      setHeldBack(reason === 'too_soon')
      if (reason === 'too_soon' && sentTo === to) setStep('code')
      refused(error)
    },
  })

  const verify = useMutation({
    mutationFn: () => apiFetch('/api/me/email/verify', { method: 'POST', body: JSON.stringify({ code }) }),
    onSuccess: async () => {
      toast.success('이메일을 바꿨어요. 이제 새 주소로 로그인하세요.')
      await refresh()
      onClose()
    },
    onError: async (error) => {
      if (await prove(error, () => verify.mutate())) return
      setCode('')
      const reason = reasonOf(error)
      // The address itself is the trouble: back to it.
      if (reason === 'email_conflict' || reason === 'domain_not_allowed' || reason === 'email_group_rule_conflict') setStep('email')
      refused(error)
    },
  })

  const busy = send.isPending || verify.isPending
  const held = lockWait > 0
  const problem = locked && held ? `코드를 여러 번 잘못 입력해 잠겼어요. ${waitText(lockWait)} 뒤에 다시 시도하세요.` : failure

  function back() {
    setStep('email')
    setFailure(null)
    setCode('')
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (busy || held) return
    setFailure(null)
    if (step === 'code') {
      if (code.length === 6) verify.mutate()
      return
    }
    if (resendWait > 0) return
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) return setFailure('올바른 이메일 주소를 입력하세요.')
    if (address === me.email.toLowerCase()) return setFailure('지금 쓰는 이메일이에요.')
    send.mutate(address)
  }

  return (
    <>
      {dialog}
      <Dialog open={open} onOpenChange={(next) => !next && !busy && onClose()}>
        <DialogContent className="sm:max-w-md">
          <form noValidate onSubmit={submit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>이메일 바꾸기</DialogTitle>
              <DialogDescription className="break-keep wrap-anywhere">
                {step === 'code'
                  ? `${sentTo ?? address} 주소로 보낸 6자리 코드를 입력하세요. 코드는 10분 동안 쓸 수 있어요. 메일이 없으면 스팸함도 확인하세요.`
                  : `새 주소로 코드를 보내 확인해요. 바꾸면 지금 주소(${me.email})로 알림이 가고, 로그인할 때는 새 주소를 써요.`}
              </DialogDescription>
            </DialogHeader>
            {step === 'email' ? (
              <Field data-invalid={problem ? true : undefined}>
                <FieldLabel htmlFor="my-email">새 이메일</FieldLabel>
                <Input id="my-email" type="email" autoFocus autoComplete="email" spellCheck={false} aria-invalid={problem ? true : undefined} value={email} onChange={(event) => setEmail(event.target.value)} />
                {problem ? <FieldError>{problem}</FieldError> : null}
              </Field>
            ) : (
              <CodeField id="my-email-code" value={code} onChange={setCode} error={problem} disabled={held} wait={Math.max(resendWait, lockWait)} sending={send.isPending} onResend={() => send.mutate(sentTo ?? address)} />
            )}
            {step === 'email' && heldBack ? (
              <Button type="button" variant="link" className="h-auto min-h-6 w-fit px-0 text-[13px] underline! underline-offset-4 max-md:min-h-10" onClick={() => { setSentTo(address); setFailure(null); setStep('code') }}>
                이미 받은 코드 입력하기
              </Button>
            ) : null}
            <DialogFooter>
              <Button type="button" variant="outline" disabled={busy} onClick={step === 'code' ? back : onClose}>
                {step === 'code' ? '주소 다시 입력' : '닫기'}
              </Button>
              <Button type="submit" className="tabular-nums" disabled={busy || held || (step === 'code' ? code.length !== 6 : resendWait > 0)}>
                {busy ? <Spinner data-icon="inline-start" /> : null}
                {step === 'code' ? '확인' : resendWait > 0 && resendWait <= 600 ? `코드 받기 (${waitText(resendWait)})` : '코드 받기'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}

export function UsernameDialog({ me, open, onClose }: { me: MyProfile; open: boolean; onClose: () => void }) {
  const { failure, setFailure, prove, refresh, stale, dialog } = useIdentityChange()
  const [name, setName] = useState(me.login)

  const save = useMutation({
    mutationFn: (username: string) => apiFetch('/api/me/username', { method: 'PUT', body: JSON.stringify({ username }) }),
    onSuccess: async () => {
      toast.success('로그인 이름을 바꿨어요.')
      await refresh()
      onClose()
    },
    onError: async (error, username) => {
      if (await prove(error, () => save.mutate(username))) return
      stale(error)
      setFailure(failureText(error, 'username'))
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (save.isPending) return
    setFailure(null)
    const problem = usernameProblem(name, me.email)
    if (problem) return setFailure(problem)
    const username = name.trim().toLowerCase()
    if (username === me.login.toLowerCase()) return onClose()
    save.mutate(username)
  }

  return (
    <>
      {dialog}
      <Dialog open={open} onOpenChange={(next) => !next && !save.isPending && onClose()}>
        <DialogContent className="sm:max-w-md">
          <form noValidate onSubmit={submit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>로그인 이름 바꾸기</DialogTitle>
              <DialogDescription className="break-keep">로그인할 때 쓰는 이름이에요. 바꾸면 내 이메일로 알림이 가요.</DialogDescription>
            </DialogHeader>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel htmlFor="my-username">로그인 이름</FieldLabel>
              <Input id="my-username" autoFocus autoComplete="username" autoCapitalize="none" spellCheck={false} aria-invalid={failure ? true : undefined} aria-describedby="my-username-rules" value={name} onChange={(event) => setName(event.target.value)} />
              <FieldDescription id="my-username-rules" className="break-keep">
                {USERNAME_RULES}
              </FieldDescription>
              {failure ? (
                <Alert variant="destructive">
                  <AlertDescription className="break-keep">{failure}</AlertDescription>
                </Alert>
              ) : null}
            </Field>
            <DialogFooter>
              <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
                닫기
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
