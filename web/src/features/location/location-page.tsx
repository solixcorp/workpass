import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { resumableRequest } from '@/lib/authorize-url'
import { appOpeningPage } from '@/lib/app-opening'
import { loginConfigQuery } from '@/lib/fingerprint'
import { CLOCK_WRONG, shareLocation, type ShareOutcome } from '@/lib/location'

const FAILURES: Record<Exclude<ShareOutcome, 'ok'>, string> = {
  outside: '허용된 장소인지 확인하지 못했어요. 지정된 장소에서 다시 시도해 주세요.',
  inaccurate: '위치가 정확하지 않아요. 위치 서비스를 켜고 다시 시도해 주세요.',
  blocked: '주소창에서 위치 공유를 허용한 뒤 다시 시도해 주세요.',
  rate_limited: '시도가 너무 많아요. 잠시 후 다시 시도해 주세요.',
  unavailable: '위치를 확인하지 못했어요. 잠시 후 다시 시도해 주세요.',
  clock: CLOCK_WRONG,
}

/**
 * Where an app sign-in lands when the organization limits sign-in to certain
 * places and this browser has not shown it is in one. After the position is
 * accepted the person goes straight back to the sign-in they started.
 */
export function LocationPage() {
  const { redirect } = useSearch({ strict: false }) as { redirect?: string }
  const { data: loginConfig } = useQuery(loginConfigQuery)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)

  async function share() {
    setFailure(null)
    setPending(true)
    const outcome = await shareLocation(loginConfig?.fingerprint ?? null)
    if (outcome === 'ok') {
      // Not into the history: Back from the app must not ask for the position again.
      window.location.replace(appOpeningPage(redirect) ?? resumableRequest(redirect) ?? '/')
      return
    }
    setPending(false)
    setFailure(FAILURES[outcome])
  }

  return (
    <AuthShell
      title="위치를 확인해 주세요"
      description="계속하려면 허용된 장소에 있는지 확인해야 해요. 정확한 위치는 저장하지 않아요."
    >
      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      <Button size="lg" className="w-full" disabled={pending} onClick={share}>
        {pending ? <Spinner data-icon="inline-start" /> : null}
        내 위치 공유
      </Button>
    </AuthShell>
  )
}
