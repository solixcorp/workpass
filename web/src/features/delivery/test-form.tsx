import { useMutation, useQuery } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { sessionQuery } from '@/lib/queries'
import { CHANNELS, testTarget, type Kind } from './rules'

/** One real message with what is saved, so a wrong key shows here and not at somebody's sign-in. */
export function TestForm({ kind, onClose }: { kind: Kind; onClose: () => void }) {
  const { data: session } = useQuery(sessionQuery)
  const [typed, setTyped] = useState<string | null>(null)
  const [wrong, setWrong] = useState<string | null>(null)
  const to = typed ?? (kind === 'email' ? (session?.user.email ?? '') : '')
  const test = useMutation({
    mutationFn: (address: string) => apiFetch<{ ok: boolean; error?: string }>(`/api/admin/delivery/${kind}/test`, { method: 'POST', body: JSON.stringify({ to: address }) }),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (test.isPending) return
    const address = testTarget(kind, to)
    setWrong(address ? null : kind === 'email' ? '받을 메일 주소를 확인해 주세요.' : '010으로 시작하는 휴대전화 번호를 입력해 주세요.')
    if (address) test.mutate(address)
  }

  const failure = test.isPending ? null : test.error ? koreanText(test.error, '보내지 못했어요. 잠시 후 다시 시도하세요.') : test.data && !test.data.ok ? (test.data.error ?? '보내지 못했어요.') : null
  return (
    <>
      <DialogHeader>
        <DialogTitle>테스트 {CHANNELS[kind].what} 보내기</DialogTitle>
        <DialogDescription>저장된 설정으로 실제 {kind === 'email' ? '메일을' : '문자를'} 한 통 보내요.</DialogDescription>
      </DialogHeader>
      <form id="delivery-test" noValidate onSubmit={submit} className="flex flex-col gap-4">
        <Field>
          <FieldLabel htmlFor="delivery-test-to">{kind === 'email' ? '받을 메일 주소' : '받을 휴대전화 번호'}</FieldLabel>
          <Input
            id="delivery-test-to"
            className="max-sm:min-h-10"
            autoComplete="off"
            inputMode={kind === 'email' ? 'email' : 'tel'}
            placeholder={kind === 'email' ? 'me@example.com' : '010-1234-5678'}
            aria-invalid={wrong ? true : undefined}
            aria-describedby={wrong ? 'delivery-test-wrong' : undefined}
            value={to}
            onChange={(event) => {
              setTyped(event.target.value)
              setWrong(null)
              test.reset()
            }}
          />
          {wrong ? <FieldError id="delivery-test-wrong">{wrong}</FieldError> : null}
        </Field>
        <div aria-live="polite" className="empty:hidden">
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription className="wrap-anywhere">{failure}</AlertDescription>
            </Alert>
          ) : test.data?.ok && !test.isPending ? (
            <Alert variant="success">
              <AlertDescription>보냈어요. {kind === 'email' ? '메일함' : '휴대전화'}에 왔는지 확인해 주세요.</AlertDescription>
            </Alert>
          ) : null}
        </div>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose}>
          닫기
        </Button>
        <Button type="submit" form="delivery-test" aria-disabled={test.isPending || undefined}>
          {test.isPending ? <Spinner data-icon="inline-start" /> : null}
          {test.data && !test.isPending ? '다시 보내기' : '보내기'}
        </Button>
      </DialogFooter>
    </>
  )
}
