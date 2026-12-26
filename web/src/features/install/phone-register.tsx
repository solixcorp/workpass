import { useQueryClient, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { FinishStep, Step } from '@/features/security/pairing/phone-pairing'
import { phoneFailure, type Failure } from '@/features/security/pairing/messages'
import { pairingApi, pairingFailure, type PairingClaim } from '@/lib/pairing/api'
import { dropPairing } from '@/lib/pairing/qr-link'
import { sessionQuery } from '@/lib/queries'

const RETRYABLE: readonly Failure[] = ['offline', 'unknown', 'limit', 'unavailable']

type Run =
  | { step: 'ask'; busy?: boolean }
  | { step: 'finish'; claim: PairingClaim }
  | { step: 'done' }
  | { step: 'problem'; reason: Failure }

/** The sign-in screen, which brings the person back here. The QR value waits in this tab's session storage. */
const signInAddress = () => {
  const address = new URL('/auth/login', window.location.origin)
  address.searchParams.set('redirect', '/phone')
  return address.href
}

/**
 * An Android browser finishes a QR pairing itself (an iPhone or iPad cannot: its browser has no key store the app
 * shares). The person signs in when needed, taps once to take the pairing, allows notifications and the phone is registered.
 */
export function RegisterHere({ pair, onGiveUp }: { pair: { id: string; qr: string }; onGiveUp(): void }) {
  const queryClient = useQueryClient()
  const session = useQuery(sessionQuery)
  const account = session.data?.user.email
  const [run, setRun] = useState<Run>({ step: 'ask' })

  const give = () => { dropPairing(); onGiveUp() }
  const claim = async () => {
    setRun({ step: 'ask', busy: true })
    try {
      setRun({ step: 'finish', claim: await pairingApi.claim(pair.id, undefined, pair.qr) })
    } catch (error) {
      const reason = pairingFailure(error)
      if (reason === 'unauthorized') void queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey })
      // Signed out: the QR value stays, so signing in again carries on without another scan.
      if (reason !== 'unauthorized' && !RETRYABLE.includes(reason)) dropPairing()
      setRun({ step: 'problem', reason })
    }
  }

  if (run.step === 'finish') {
    return (
      <FinishStep status={run.claim.status} notifications={run.claim.notifications} onDone={() => {
        dropPairing()
        void queryClient.invalidateQueries({ queryKey: ['push'] })
        setRun({ step: 'done' })
      }} />
    )
  }
  if (run.step === 'done') {
    return (
      <Step title="승인 기기로 등록했어요" text="이제 다른 곳에서 로그인할 때 이 휴대폰에서 숫자를 눌러 승인해요. 컴퓨터 화면도 저절로 바뀌어요." done>
        <Button size="lg" className="w-full" asChild><Link to="/security" search={{ view: 'push' } as never}>WorkPass 열기</Link></Button>
      </Step>
    )
  }
  if (run.step === 'problem') {
    const said = phoneFailure(run.reason)
    return (
      <Step title={said.title} text={said.text}>
        {run.reason === 'unauthorized' ? <Button size="lg" className="w-full" asChild><a href={signInAddress()}>로그인하기</a></Button>
          : RETRYABLE.includes(run.reason) ? <Button size="lg" className="w-full" onClick={() => void claim()}>다시 시도</Button>
            : <Button size="lg" className="w-full" onClick={give}>확인</Button>}
      </Step>
    )
  }
  if (session.isPending) {
    return <p role="status" className="flex items-center justify-center gap-2 text-sm text-ink-2"><Spinner />확인하고 있어요.</p>
  }
  if (!account) {
    return (
      <Step title="이 휴대폰을 승인 기기로 등록할까요?" text="컴퓨터에서 쓰는 WorkPass 계정으로 로그인하면 등록을 이어서 할 수 있어요.">
        <Button size="lg" className="w-full" asChild><a href={signInAddress()}>로그인하고 등록하기</a></Button>
        <Button size="lg" variant="ghost" className="w-full" onClick={give}>등록하지 않기</Button>
      </Step>
    )
  }
  return (
    <Step title="이 휴대폰을 승인 기기로 등록할까요?" text={<><span className="font-medium wrap-anywhere text-ink">{account}</span> 계정으로 로그인했어요. 컴퓨터에서 등록을 시작한 계정과 같아야 해요.</>}>
      <Button size="lg" className="w-full" disabled={run.busy} onClick={() => void claim()}>
        {run.busy ? <Spinner data-icon="inline-start" /> : null}이 휴대폰 등록하기
      </Button>
      <Button size="lg" variant="ghost" className="w-full" disabled={run.busy} onClick={give}>등록하지 않기</Button>
    </Step>
  )
}
