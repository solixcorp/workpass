import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { AuthWait, SignInShell } from '@/components/auth-shell'
import { CopyButton } from '@/components/copy-button'
import { Button } from '@/components/ui/button'
import { ENDED, endedBy } from '@/features/approvals/ciba'
import { withParticle } from '@/features/notifications/notice'
import { ApiError, apiFetch } from '@/lib/api'
import { AnswerFailed, openingLeft, openingRefusal, passOpening, sameFactor, type FactorStage, type OpeningRefusal, type Stop } from '@/lib/app-opening'
import { IDLE, Refusal, type AttemptState, type Task } from '@/lib/attempt'
import { resumableRequest } from '@/lib/authorize-url'
import { fingerprintEventId, loginConfigQuery, openBrowserId } from '@/lib/fingerprint'
import { stepUpQuery } from '@/lib/queries'
import { reportLine } from '@/lib/trace'
import { useAttempts } from '@/lib/use-attempts'
import { AttemptStatus, ENTERING, EnteringSpinner } from './attempt-controls'
import { TwoFactorForm } from './two-factor-form'

/**
 * Where everyone passes on the way into an app: this device is checked, a second factor is asked for when the app
 * wants one, and the app's own request goes on. It looks like the last screen of the sign-in, so that the two read
 * as one, and nothing on it waits for its own sake.
 */
export function VerifyDevicePage() {
  const { opening } = useSearch({ from: '/verify-device' })
  return opening ? <AppOpening key={opening} id={opening} /> : <LegacyDeviceCheck />
}

type App = { name: string; icon: string | null }

/** Longer than the browser needs to leave, and than a slow check takes. */
const SLOW_AFTER = 8000

function AppOpening({ id }: { id: string }) {
  const queryClient = useQueryClient()
  const [app, setApp] = useState<App>()
  const [stop, setStop] = useState<Stop | null>(null)
  const [refusal, setRefusal] = useState<OpeningRefusal | null>(null)
  /** Counts the walks: the first one, and one more for every retry. */
  const [walk, setWalk] = useState(0)
  const [waiting, setWaiting] = useState(false)

  const pass = (signal: AbortSignal) =>
    passOpening(id, signal, {
      call: apiFetch,
      event: async () => fingerprintEventId((await queryClient.fetchQuery(loginConfigQuery)).fingerprint, 'oauth.authorize'),
      openId: openBrowserId,
      go: (address) => window.location.replace(address),
      wait: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      now: () => Date.now(),
      onApp: setApp,
      onWait: (seconds) => setWaiting(seconds > 0),
    })
  const latest = useRef(pass)
  useEffect(() => {
    latest.current = pass
  })

  useEffect(() => {
    const controller = new AbortController()
    latest.current(controller.signal).then(
      (next) => !controller.signal.aborted && setStop(next),
      (error: unknown) => !controller.signal.aborted && setRefusal(openingRefusal(error)),
    )
    return () => controller.abort()
  }, [walk])

  function again() {
    setRefusal(null)
    setStop(null)
    setWaiting(false)
    setWalk((count) => count + 1)
  }

  if (refusal) return <Refused refusal={refusal} app={app} onRetry={again} />
  if (stop?.at === 'answered') return <Answered answer={stop.answer} app={app} />
  if (stop?.at === 'factor') {
    return <Factor key={`${stop.stage.bindFactor}:${stop.stage.reasons}`} id={id} stage={stop.stage} app={app} pass={pass} onStop={setStop} onRefused={(error) => setRefusal(openingRefusal(error))} onExpired={again} />
  }
  return <Passing key={stop ? 'leaving' : walk} leaving={stop !== null} waiting={waiting} app={app} />
}

/** The app's second factor. What follows it runs under the button that was pressed, until the browser is gone. */
function Factor({ id, stage, app, pass, onStop, onRefused, onExpired }: {
  id: string
  stage: FactorStage
  app?: App
  pass: (signal: AbortSignal) => Promise<Stop>
  onStop: (stop: Stop) => void
  onRefused: (error: unknown) => void
  onExpired: () => void
}) {
  const [state, attempts] = useAttempts()
  const { ui, bindFactor, expiresAt } = stage
  // The server's sentence is about the account. Without a reason of the session's own, it is this app that asks.
  const why = stage.reasons ? ui.description : bindFactor ? '이 앱은 열 때마다 본인인지 확인해요.' : '이 앱을 열려면 본인인지 한 번 더 확인해야 해요.'

  // Its time is over: the server is asked, and says so. Without this the right code would read as a wrong one.
  const expired = useRef(onExpired)
  useEffect(() => {
    expired.current = onExpired
  })
  useEffect(() => {
    const timer = setTimeout(() => expired.current(), openingLeft(expiresAt, Date.now()) + 500)
    return () => clearTimeout(timer)
  }, [expiresAt])

  const goOn: Task = async (attempt) => {
    let next: Stop
    try {
      next = await attempt.untimed(() => pass(attempt.signal))
    } catch (error) {
      if (!(error instanceof AnswerFailed) && !(error instanceof ApiError && error.status < 500)) throw error
      onRefused(error)
      return
    }
    if (next.at === 'leaving') return attempt.hold()
    if (next.at === 'factor' && sameFactor(stage, next.stage)) {
      throw new Refusal({ text: '이 방법으로는 앱을 열 수 없어요. 다른 방법으로 확인하세요.', place: 'box' })
    }
    onStop(next)
  }

  return (
    <Screen app={app} state={state} entered backdrop={false} title={ui.title} destination={app ? `${app.name}에 로그인하고 있어요.` : undefined} description={why} status={<AttemptStatus state={state} />}>
      <TwoFactorForm
        ui={ui}
        appOpening={bindFactor ? id : undefined}
        shared={[state, attempts]}
        onVerified={goOn}
        // A refusal here is no news: the walk that follows says what it means.
        alreadyDone={(signal) =>
          apiFetch<{ state: string }>(`/api/security/app-openings/${id}`, { signal }).then(
            (now) => now.state === 'ready',
            (error: unknown) => {
              if (error instanceof ApiError && error.status < 500) return false
              throw error
            },
          )
        }
      />
    </Screen>
  )
}

/** On the way through. Only when that takes unusually long is there anything to read or press. */
function Passing({ app, leaving = false, waiting = false }: { app?: App; leaving?: boolean; waiting?: boolean }) {
  const [slow, setSlow] = useState(false)
  useEffect(() => {
    const timer = setTimeout(() => setSlow(true), SLOW_AFTER)
    return () => clearTimeout(timer)
  }, [])
  return (
    <Screen
      app={app}
      // As the sign-in leaves it: someone who comes from there sees one screen, not two.
      state={{ ...IDLE, stage: 'done' }}
      still
      title={ENTERING.title}
      description={app ? `확인이 끝나면 ${withParticle(app.name, '을')} 열어요.` : ENTERING.description}
      status={
        <div role="status" className="flex flex-col items-center gap-1 text-center text-[13px] leading-[1.5] text-ink-2 break-keep">
          {waiting ? (
            <p className="auth-say">기기 확인이 잠깐 몰려 있어요. 곧 이어서 확인해요.</p>
          ) : slow ? (
            <>
              <p className="auth-say">{leaving ? '앱이 열렸다면 이 창을 닫아도 돼요.' : '확인이 조금 오래 걸리고 있어요.'}</p>
              <Button variant="link" size="sm" className="h-8 text-[13px] text-ink-2 hover:text-ink" asChild>
                <a href="/">내 앱에서 다시 열기</a>
              </Button>
            </>
          ) : null}
        </div>
      }
    >
      <EnteringSpinner />
    </Screen>
  )
}

/** The app does not open. What it was, what to do about it, and one button that does it. */
function Refused({ refusal, app, onRetry }: { refusal: Omit<OpeningRefusal, 'code'> & { code?: string }; app?: App; onRetry: () => void }) {
  const { title, text, way, code = 'invalid_request', trace, wait = null } = refusal
  const approvalRequired = code === 'approval_device_required'
  const [at] = useState(() => Date.now())
  const left = useSecondsLeft(wait)
  const link = (address: string, label: string, variant: 'default' | 'outline' = 'default') => (
    <Button size="lg" variant={variant} className="w-full" asChild>
      <a href={address}>{label}</a>
    </Button>
  )
  return (
    <Screen app={app} state={{ ...IDLE, stage: 'failed' }} entered title={title} destination={app?.name} description={text}>
      <div className="flex flex-col gap-2">
        {way === 'retry' ? (
          <>
            <Button type="button" size="lg" className="w-full" disabled={left > 0} onClick={onRetry}>
              {left > 0 ? `${left}초 뒤에 다시 시도할 수 있어요` : '다시 시도하기'}
            </Button>
            {link('/', '내 앱으로 가기', 'outline')}
          </>
        ) : way === 'security' ? (
          // In a new tab, so that this opening is still here to go on with once the factor is added.
          <>
            <Button size="lg" className="w-full" asChild>
              <a href={approvalRequired ? '/security?view=push' : '/security'} target="_blank" rel="noopener">
                {approvalRequired ? '승인 기기 등록하기' : '2차 인증 등록하기'}
              </a>
            </Button>
            <Button type="button" size="lg" variant="outline" className="w-full" onClick={onRetry}>
              등록을 마쳤어요
            </Button>
          </>
        ) : (
          link('/', way === 'sign-in' ? '로그인하기' : '내 앱으로 가기')
        )}
      </div>
      {trace ? (
        <div className="mt-1.5 flex items-center justify-between gap-3 border-t pt-4 text-xs leading-[1.55] text-ink-2">
          <span className="min-w-0">
            추적 코드 <code className="wrap-anywhere text-ink">{trace}</code>
          </span>
          <CopyButton text={reportLine(code, trace, at)} label="추적 코드 복사" size="sm" />
        </div>
      ) : null}
    </Screen>
  )
}

/** Whole seconds until `seconds` from the first render have passed; 0 without a wait. */
function useSecondsLeft(seconds: number | null): number {
  const [until] = useState(() => (seconds ? Date.now() + seconds * 1000 : 0))
  const [left, setLeft] = useState(seconds ?? 0)
  useEffect(() => {
    if (!until) return
    const timer = setInterval(() => {
      const next = Math.max(0, Math.ceil((until - Date.now()) / 1000))
      setLeft(next)
      if (!next) clearInterval(timer)
    }, 250)
    return () => clearInterval(timer)
  }, [until])
  return left
}

/** An approval that was held for the check, now given: the page it came from is gone, so its result is here. */
function Answered({ answer, app }: { answer: unknown; app?: App }) {
  const given = answer as { status?: string; reason?: string } | null
  const { title, text } =
    given?.status === 'approved'
      ? { title: ENDED.approved.title, text: '로그인하던 앱이나 기기로 돌아가세요. 몇 초 안에 저절로 이어져요.' }
      : given?.status === 'denied'
        ? endedBy({ status: 'denied', reason: given.reason }) === 'wrong_number'
          ? ENDED.wrong_number
          : // Device Flow or CIBA: which one is not known here, so nothing is said about how it started.
            { title: '요청을 거절했어요', text: '앱이나 기기에 로그인되지 않았어요. 내가 시작하지 않은 요청이라면 또 와도 거절하세요.' }
        : { title: '기기를 인증했어요', text: '원래 하던 화면으로 돌아가세요.' }
  return (
    <Screen app={app} state={{ ...IDLE, stage: given?.status === 'denied' ? 'idle' : 'done' }} entered title={title} description={text}>
      <Button size="lg" variant="outline" className="w-full" asChild>
        <a href="/">내 앱으로 가기</a>
      </Button>
    </Screen>
  )
}

/** The sign-in card, in the same place on every one of these screens. It shows once the organization is known. */
function Screen({ app, ...props }: {
  app?: App
  state: AttemptState
  title: string
  destination?: string
  description?: string
  still?: boolean
  backdrop?: boolean
  entered?: boolean
  status?: ReactNode
  children?: ReactNode
}) {
  const config = useQuery(loginConfigQuery)
  if (config.isPending) return <AuthWait />
  // Nothing here is held back while it runs: the controls say themselves what they are doing.
  return <SignInShell {...props} organization={config.data?.organization} app={app} />
}

/** The check of an app's request that came in its address, without an opening. */
function LegacyDeviceCheck() {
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
    // The authorize address reads no event (the app opening checks the device itself), so none is made here:
    // every one would be a billed identification for nothing.
    window.location.replace(target)
  }, [target, loginConfig, waitingForChallenge, needsSecondFactor, unknown, challenge, attempt])

  function again() {
    setFailed(false)
    setAttempt((count) => count + 1)
    if (unknown) void stepUp.refetch()
  }

  if (!target) {
    return <Refused refusal={{ title: '앱을 다시 열어 주세요', text: '앱이 보낸 요청을 읽지 못했어요. 내 앱에서 다시 여세요.', way: 'apps', trace: null }} onRetry={again} />
  }
  if (needsSecondFactor && stepUp.data?.required) {
    const ui = stepUp.data.ui
    return (
      <Screen state={IDLE} entered backdrop={false} title={ui.title} description={ui.description}>
        <TwoFactorForm
          ui={ui}
          onVerified={async () => {
            await queryClient.invalidateQueries({ queryKey: ['step-up'] })
          }}
        />
      </Screen>
    )
  }
  if (failed || (unknown && !stepUp.isFetching)) return <Refused refusal={openingRefusal(null)} onRetry={again} />
  return <Passing key={attempt} />
}
