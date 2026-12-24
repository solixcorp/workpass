import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { resumableRequest } from '@/lib/authorize-url'
import { fingerprintEventId, loginConfigQuery } from '@/lib/fingerprint'
import { stepUpQuery } from '@/lib/queries'
import { TwoFactorForm } from './two-factor-form'

/**
 * Where an app's authorization request lands when this browser has not yet
 * been checked. It reads the device, asks for a second factor when the server
 * wants one, then resumes the same request with the device event attached.
 */
export function VerifyDevicePage() {
  const queryClient = useQueryClient()
  const { next, challenge } = useSearch({ from: '/verify-device' })
  const target = resumableRequest(next)
  const { data: loginConfig } = useQuery(loginConfigQuery)
  const stepUp = useQuery({ ...stepUpQuery, enabled: Boolean(challenge) })
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const started = useRef(-1)

  const needsSecondFactor = Boolean(challenge) && stepUp.data?.required === true && stepUp.data.state === 'pending'
  const waitingForChallenge = Boolean(challenge) && stepUp.isPending
  // Without knowing what is asked, going on would only lead back here.
  const unknown = Boolean(challenge) && stepUp.isError

  useEffect(() => {
    if (!target || !loginConfig || waitingForChallenge || needsSecondFactor || unknown) return
    if (started.current === attempt) return
    started.current = attempt
    setFailed(false)
    void (async () => {
      const eventId = await fingerprintEventId(loginConfig.fingerprint, 'oauth.authorize')
      if (!eventId) {
        // It came for the second factor, which is done: the device check may not even be set up. If the
        // server does want it, it says so by coming back without `challenge`.
        if (challenge) window.location.replace(target)
        else setFailed(true)
        return
      }
      // Appended as written, so the request the app signed keeps its exact encoding.
      window.location.replace(`${target}&fingerprint_event_id=${encodeURIComponent(eventId)}`)
    })()
  }, [target, loginConfig, waitingForChallenge, needsSecondFactor, unknown, challenge, attempt])

  if (!target) {
    return (
      <AuthShell title="기기 확인">
        <Alert variant="destructive">
          <AlertDescription>잘못된 요청이에요. 로그인하려던 앱에서 다시 시도하세요.</AlertDescription>
        </Alert>
      </AuthShell>
    )
  }

  if (needsSecondFactor && stepUp.data?.required) {
    const ui = stepUp.data.ui
    return (
      <AuthShell title={ui.title} description={ui.description}>
        <TwoFactorForm
          ui={ui}
          onVerified={async () => {
            await queryClient.invalidateQueries({ queryKey: ['step-up'] })
          }}
        />
      </AuthShell>
    )
  }

  return (
    <AuthShell title="기기 확인">
      {failed || (unknown && !stepUp.isFetching) ? (
        <>
          <Alert variant="destructive">
            <AlertDescription>기기를 확인하지 못했어요. 잠시 후 다시 시도하세요.</AlertDescription>
          </Alert>
          <Button
            size="lg"
            className="w-full"
            onClick={() => {
              setAttempt((count) => count + 1)
              if (unknown) void stepUp.refetch()
            }}
          >
            다시 시도
          </Button>
        </>
      ) : (
        <div className="flex items-center justify-center gap-2 text-sm text-ink-2" role="status">
          <Spinner aria-hidden="true" />
          기기를 확인하는 중이에요…
        </div>
      )}
    </AuthShell>
  )
}
