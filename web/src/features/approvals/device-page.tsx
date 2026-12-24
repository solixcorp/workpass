import { useMutation } from '@tanstack/react-query'
import { CheckCircle2Icon, XCircleIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { ScopeList } from './scope-list'

type Pending = { client_name: string; scopes: string[]; expires_in: number }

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
  const [code, setCode] = useState(initial.toUpperCase())
  const [confirmed, setConfirmed] = useState(false)
  const [pending, setPending] = useState<(Pending & { code: string }) | null>(null)
  const [outcome, setOutcome] = useState<'approved' | 'denied' | null>(null)
  const [failure, setFailure] = useState<string | null>(null)

  const lookup = useMutation({
    mutationFn: (value: string) => apiFetch<Pending>('/api/device/flow/verify', { method: 'POST', body: JSON.stringify({ user_code: value }) }),
    onSuccess: (data, value) => setPending({ ...data, code: value }),
    onError: (error) =>
      setFailure(
        error instanceof ApiError && error.status === 409
          ? '이미 처리된 요청이에요.'
          : '코드를 찾을 수 없거나 만료됐어요. 기기에 표시된 코드를 다시 확인하세요.',
      ),
  })
  const decide = useMutation({
    mutationFn: (approve: boolean) =>
      apiFetch<{ status: 'approved' | 'denied' }>(`/api/device/flow/${approve ? 'approve' : 'deny'}`, { method: 'POST', body: JSON.stringify({ user_code: pending!.code }) }),
    onSuccess: (data) => setOutcome(data.status),
    onError: () => setFailure('처리하지 못했어요. 요청이 만료됐을 수 있어요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (code.trim()) lookup.mutate(code.trim())
  }

  return (
    <div className="mx-auto flex w-full max-w-md flex-col gap-8">
      <PageHeader title="기기 로그인" description="TV나 터미널처럼 입력하기 어려운 기기에서 내 계정으로 로그인해요." />

      {outcome ? (
        <div className="flex flex-col items-center gap-3 rounded-lg border bg-card p-8 text-center">
          {outcome === 'approved' ? <CheckCircle2Icon className="size-[22px] text-ok-text" /> : <XCircleIcon className="size-[22px] text-ink-3" />}
          <p className="text-sm font-medium">{outcome === 'approved' ? '승인했어요. 기기로 돌아가세요.' : '거절했어요.'}</p>
        </div>
      ) : pending ? (
        <div className="flex flex-col gap-5 rounded-lg border bg-card p-5">
          <p className="text-sm">
            기기 <strong className="font-semibold">{pending.client_name}</strong>이(가) 접근을 요청해요.
          </p>
          <section className="flex flex-col gap-2">
            <h2 className="text-sm font-semibold text-ink">기기 코드</h2>
            <p className="w-fit rounded-md bg-surface-2 px-3 py-1.5 font-mono text-lg tracking-widest text-ink">{asShown(pending.code)}</p>
            <p className="text-[13px] text-ink-2">기기에 표시된 코드와 같은지 확인해 주세요. 다르면 거절하세요.</p>
          </section>
          <section className="flex flex-col gap-3">
            <h2 className="text-sm font-semibold text-ink">요청하는 권한</h2>
            <ScopeList scopes={pending.scopes} />
          </section>
          <p className="text-xs text-ink-3">내가 방금 연 기기가 아니라면 거절하세요.</p>
          {fromLink ? (
            <Field orientation="horizontal">
              <Checkbox id="device-code-match" checked={confirmed} onCheckedChange={(on) => setConfirmed(on === true)} />
              <FieldLabel htmlFor="device-code-match">내 기기 화면에 같은 코드가 보여요</FieldLabel>
            </Field>
          ) : null}
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <div className="flex gap-2">
            <Button disabled={decide.isPending || (fromLink && !confirmed)} onClick={() => { setFailure(null); decide.mutate(true) }}>
              {decide.isPending ? <Spinner data-icon="inline-start" /> : null}
              승인
            </Button>
            <Button variant="outline" disabled={decide.isPending} onClick={() => { setFailure(null); decide.mutate(false) }}>
              거절
            </Button>
          </div>
        </div>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-4 rounded-lg border bg-card p-5" autoComplete="off">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="device-code">기기 코드</FieldLabel>
              <Input id="device-code" className="font-mono" value={code} onChange={(event) => setCode(event.target.value.toUpperCase())} maxLength={16} autoFocus />
              <FieldDescription>
                {fromLink
                  ? '링크에 담긴 코드예요. 내 기기 화면에 보이는 코드와 같은지 확인해 주세요. 코드는 10분 뒤 만료돼요.'
                  : '기기 화면에 표시된 코드를 입력하세요. 코드는 10분 뒤 만료돼요.'}
              </FieldDescription>
            </Field>
          </FieldGroup>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <div>
            <Button type="submit" disabled={lookup.isPending || !code.trim()}>
              {lookup.isPending ? <Spinner data-icon="inline-start" /> : null}
              계속
            </Button>
          </div>
        </form>
      )}
    </div>
  )
}
