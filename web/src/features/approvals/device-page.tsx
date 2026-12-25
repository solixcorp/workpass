import { useMutation } from '@tanstack/react-query'
import { Fragment, useEffect, useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from '@/components/ui/input-otp'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch, NetworkError } from '@/lib/api'
import { withParticle } from '@/features/notifications/notice'
import { countryName } from '@/features/network/labels'
import { throughCheck } from '@/lib/app-opening'
import { ApprovalShell } from './approval-shell'
import { scopeLabel } from './scopes'

type Pending = {
  client_name: string
  scopes: string[]
  expires_in: number
  request_context?: { city: string | null; country: string | null; device: string | null } | null
}

const CODE_WARNING = '누군가 메시지나 전화로 알려 준 코드는 입력하거나 승인하지 마세요.'

const CODE_LENGTH = 8
/** The letters alone, however the code was written: "lhkz-tzsp" and "LHKZ TZSP" are one. */
const lettersOf = (text: string) => text.replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, CODE_LENGTH)

/** "LHKZ-TZSP", as the device writes it, however it was typed here: the two are compared by eye. */
const asShown = (code: string) => code.replace(/[\s-]/g, '').replace(/^(.{4})(.{4})$/, '$1-$2')

/**
 * Enter the code a device shows, see what it asks for, then approve or deny.
 * A code that came in the link (`?user_code=`) may come from someone else's
 * device, so it is shown next to the request and has to be confirmed against
 * the screen of the device in hand before approval.
 */
export function DevicePage() {
  const initial = new URLSearchParams(window.location.search).get('user_code') ?? ''
  const fromLink = initial.trim().length > 0
  const [code, setCode] = useState(() => lettersOf(initial))
  const [confirmed, setConfirmed] = useState(false)
  const [pending, setPending] = useState<(Pending & { code: string; expiresAt: number }) | null>(null)
  const [expired, setExpired] = useState(false)
  const [outcome, setOutcome] = useState<'approved' | 'denied' | null>(null)
  const [failure, setFailure] = useState<string | null>(null)

  const lookup = useMutation({
    mutationFn: (value: string) => apiFetch<Pending>('/api/device/flow/verify', { method: 'POST', body: JSON.stringify({ user_code: value }) }),
    onSuccess: (data, value) => {
      setExpired(false)
      setConfirmed(false)
      setPending({ ...data, code: value, expiresAt: Date.now() + data.expires_in * 1000 })
    },
    onError: (error) =>
      setFailure(
        error instanceof NetworkError
          ? '서버에서 답을 받지 못했어요. 연결을 확인하고 다시 시도하세요.'
          : error instanceof ApiError && error.status === 409
            ? '이미 처리된 요청이에요.'
            : error instanceof ApiError && (error.status === 429 || error.status >= 500)
              ? '지금은 코드를 확인할 수 없어요. 잠시 뒤 다시 시도하세요.'
              : '코드를 찾을 수 없거나 만료됐어요. 기기에 표시된 코드를 다시 확인하세요.',
      ),
  })
  const decide = useMutation({
    mutationFn: (approve: boolean) =>
      throughCheck(apiFetch<{ status: 'approved' | 'denied' }>(`/api/device/flow/${approve ? 'approve' : 'deny'}`, { method: 'POST', body: JSON.stringify({ user_code: pending!.code }) })),
    onSuccess: (data) => setOutcome(data.status),
    onError: (error) => {
      setFailure(
        error instanceof NetworkError
          ? '서버에서 답을 받지 못했어요. 연결을 확인하고 다시 시도하세요.'
          : error instanceof ApiError && error.status === 403
            ? '회사 정책 때문에 지금은 승인할 수 없어요. 필요하면 관리자에게 문의하세요.'
            : error instanceof ApiError && (error.status === 429 || error.status >= 500)
              ? '아직 처리하지 못했어요. 잠시 뒤 다시 시도하세요.'
              : '이미 처리됐거나 시간이 지난 요청이에요. 기기에서 새 코드를 받으세요.',
      )
    },
  })

  const expiresAt = pending?.expiresAt
  useEffect(() => {
    if (!expiresAt) return
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, expiresAt - Date.now()))
    return () => window.clearTimeout(timer)
  }, [expiresAt])

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (code.length === CODE_LENGTH && !lookup.isPending) lookup.mutate(code)
  }

  const from = pending?.request_context
  const where = [from?.city, countryName(from?.country)].filter(Boolean).join(', ')

  return (
    <ApprovalShell
      title="기기 코드 로그인"
      description={pending || outcome ? undefined : '로그인하려는 기기 화면에 나온 코드를 입력하세요.'}
      step={outcome ? 2 : pending ? 1 : 0}
      leave={outcome !== null}
      plain
    >

      {outcome ? (
        <div className="flex flex-col items-center gap-3 py-4 text-center break-keep">
          <p className="text-sm font-medium">{outcome === 'approved' ? '승인했어요. 기기로 돌아가세요.' : '거절했어요.'}</p>
        </div>
      ) : pending ? (
        <div className="flex flex-col gap-4">
          <p className="text-center text-sm break-keep">
            <strong className="font-semibold wrap-anywhere">{pending.client_name}</strong>
            {withParticle(pending.client_name, '이').slice(pending.client_name.length)} 내 계정으로 로그인하려고 해요.
          </p>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 border-y py-3 text-[13px]">
            <dt className="text-ink-2">요청 위치</dt>
            <dd className="wrap-anywhere">{where ? `${where} (추정)` : '알 수 없어요'}</dd>
            <dt className="text-ink-2">요청 기기</dt>
            <dd className="wrap-anywhere">{from?.device ?? '알 수 없어요'}</dd>
          </dl>
          <section className="flex flex-col items-center gap-2 text-center">
            <h2 className="text-sm font-semibold text-ink">기기 코드</h2>
            <p className="w-fit rounded-md bg-surface-2 px-3 py-1.5 font-mono text-lg tracking-widest text-ink">{asShown(pending.code)}</p>
            <p className="text-[13px] text-ink-2">기기에 표시된 코드와 같은지 확인해 주세요. 다르면 거절하세요.</p>
          </section>
          <section className="flex flex-col gap-1">
            <h2 className="text-sm font-semibold text-ink">요청하는 권한</h2>
            <p className="text-[13px] wrap-anywhere text-ink-2">{pending.scopes.map((scope) => scopeLabel(scope).title).join(', ')}</p>
          </section>
          <p className="border-l-2 pl-3 text-[13px] break-keep text-ink-2">{CODE_WARNING} 직접 시작한 로그인만 승인하세요.</p>
          {fromLink && !expired ? (
            <Field orientation="horizontal">
              <Checkbox id="device-code-match" checked={confirmed} onCheckedChange={(on) => setConfirmed(on === true)} />
              <FieldLabel htmlFor="device-code-match">내 기기 화면에 같은 코드가 보여요</FieldLabel>
            </Field>
          ) : null}
          {failure || expired ? (
            <Alert variant="destructive">
              <AlertDescription>{expired ? '코드가 만료됐어요. 기기에서 새 코드를 받으세요.' : failure}</AlertDescription>
            </Alert>
          ) : null}
          <div className="grid grid-cols-2 gap-2">
            {expired && !decide.isPending ? (
              <Button size="lg" className="col-span-2" onClick={() => { setCode(''); setPending(null); setFailure(null) }}>새 코드 입력</Button>
            ) : (
              <>
                <Button size="lg" disabled={decide.isPending || (fromLink && !confirmed)} onClick={() => { setFailure(null); decide.mutate(true) }}>
                  {decide.isPending ? <Spinner data-icon="inline-start" /> : null}
                  승인
                </Button>
                <Button variant="outline" size="lg" disabled={decide.isPending} onClick={() => { setFailure(null); decide.mutate(false) }}>
                  거절
                </Button>
              </>
            )}
          </div>
        </div>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-4" autoComplete="off">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="device-code">기기 코드</FieldLabel>
              <InputOTP id="device-code" maxLength={CODE_LENGTH} value={code} onChange={(value) => { setFailure(null); setCode(lettersOf(value)) }}
                pattern="^[A-Za-z0-9]*$" inputMode="text" pasteTransformer={lettersOf} autoFocus autoCapitalize="characters" autoComplete="off" data-1p-ignore
                aria-invalid={failure ? true : undefined} aria-describedby="device-code-hint"
                onComplete={(value: string) => { if (!lookup.isPending) lookup.mutate(lettersOf(value)) }}>
                {[0, 4].map((from) => (
                  <Fragment key={from}>
                    {from ? <InputOTPSeparator /> : null}
                    <InputOTPGroup>
                      {[0, 1, 2, 3].map((index) => <InputOTPSlot key={index} index={from + index} className="font-mono uppercase" />)}
                    </InputOTPGroup>
                  </Fragment>
                ))}
              </InputOTP>
              <FieldDescription id="device-code-hint">
                {fromLink
                  ? '내 기기 화면에 보이는 코드와 같은지 확인하세요. 코드는 발급한 뒤 10분 동안 쓸 수 있어요.'
                  : '코드는 발급한 뒤 10분 동안 쓸 수 있어요.'}
              </FieldDescription>
            </Field>
          </FieldGroup>
          <p className="border-l-2 pl-3 text-[13px] break-keep text-ink-2">{CODE_WARNING}</p>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <div className="*:w-full">
            <Button type="submit" size="lg" disabled={lookup.isPending || code.length < CODE_LENGTH}>
              {lookup.isPending ? <Spinner data-icon="inline-start" /> : null}
              계속
            </Button>
          </div>
        </form>
      )}
    </ApprovalShell>
  )
}
