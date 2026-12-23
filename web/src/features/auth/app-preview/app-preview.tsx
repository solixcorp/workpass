import { RotateCwIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ComponentProps, type ReactNode } from 'react'
import { SignInShell } from '@/components/auth-shell'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { IDLE, isBusy, type AttemptState, type Stage } from '@/lib/attempt'
import { SignedInList } from '../attempt-controls'
import { previewConfirmer, type AppConfirmation, type AppResult } from './app-method'

const STAGES: Record<'waiting' | AppResult, Stage> = { waiting: 'running', confirmed: 'done', not_opened: 'idle' }
const OUTCOMES: Array<[AppResult, string]> = [['confirmed', '확인됨'], ['not_opened', '열리지 않음']]

/**
 * The three states of the app confirming the person. A preview (see app-method.ts): "confirmed" is only
 * a picture of the last screen. It signs nobody in, sends nothing and goes nowhere.
 */
export default function AppPreview({
  shell,
  account,
  state,
  onLeave,
}: {
  shell: Pick<ComponentProps<typeof SignInShell>, 'organization' | 'app' | 'step'>
  account?: { identifier: string; action?: ReactNode }
  /** The sign-in's own requests: "변경" is one, and ends the wait. */
  state: AttemptState
  /** Back to the list; `failed` when the app did not confirm. */
  onLeave: (failed: boolean) => void
}) {
  const [phase, setPhase] = useState<'waiting' | AppResult>('waiting')
  const [outcome, setOutcome] = useState<AppResult>('confirmed')
  // Every opening is a new step, so it comes in and takes the focus like any other.
  const [opening, setOpening] = useState(0)
  const [turn, setTurn] = useState(0)
  const running = useRef<AppConfirmation | null>(null)
  const leaving = state.stage !== 'idle'

  useEffect(() => {
    if (phase !== 'waiting' || leaving) return
    const confirmation = previewConfirmer(() => outcome).open()
    running.current = confirmation
    void confirmation.result.then((result) => {
      if (running.current !== confirmation) return
      setPhase(result)
      setTurn((count) => count + 1)
    })
    return () => {
      running.current = null
      confirmation.cancel()
    }
  }, [phase, outcome, opening, leaving])

  function open() {
    setPhase('waiting')
    setOpening((count) => count + 1)
    if (phase !== 'waiting') setTurn((count) => count + 1)
  }

  const common = {
    ...shell,
    entered: true,
    step: (shell.step ?? 0) + turn / 100,
    state: leaving ? state : { ...IDLE, stage: STAGES[phase] },
    busy: leaving && isBusy(state),
  }
  const link = (label: string, press: () => void) => (
    <Button type="button" variant="link" size="sm" className="h-8 text-[13px] text-ink-2 hover:text-ink" onClick={press}>
      {label}
    </Button>
  )
  const inline = 'relative h-auto px-0 text-[13px] text-ink decoration-current! after:absolute after:-inset-2'

  if (phase === 'confirmed') {
    return (
      <SignInShell {...common} title="확인했어요" description={`${shell.app?.name ?? '앱'} 화면이 곧 열려요`}>
        <SignedInList
          account={account?.identifier}
          proof={['WorkPass 앱']}
          last={{ title: '미리보기에서는 여기서 멈춰요', text: '실제로 로그인되지 않았어요', spinner: false }}
        />
        <div className="flex justify-center">{link('확인 방법 목록으로 돌아가기', () => onLeave(false))}</div>
      </SignInShell>
    )
  }

  const waiting = phase === 'waiting'
  return (
    <SignInShell
      {...common}
      title={waiting ? 'WorkPass 앱을 여는 중' : '앱이 열리지 않았어요'}
      destination={waiting ? '브라우저에 창이 뜨면' : '앱이 설치되어 있는지 확인하고'}
      description={waiting ? '‘WorkPass 열기’를 누르세요' : '다시 열어 보세요'}
      account={account}
      status={
        <fieldset className="flex flex-wrap items-center justify-center gap-1.5 text-xs text-ink-2">
          <legend className="sr-only">미리보기 결과</legend>
          <span aria-hidden="true">미리보기 결과</span>
          {OUTCOMES.map(([value, label]) => (
            <Button key={value} type="button" size="xs" variant={outcome === value ? 'secondary' : 'outline'} aria-pressed={outcome === value} onClick={() => setOutcome(value)}>
              {label}
            </Button>
          ))}
        </fieldset>
      }
    >
      {waiting ? (
        <Button type="button" size="lg" className="w-full" aria-disabled data-hot>
          <Spinner data-icon="inline-start" />
          앱에서 확인을 기다리는 중
        </Button>
      ) : (
        <Button type="button" size="lg" className="w-full" onClick={open}>
          <RotateCwIcon data-icon="inline-start" aria-hidden="true" />
          WorkPass 앱 다시 열기
        </Button>
      )}
      <div className="flex flex-col items-center gap-1.5 text-[13px] text-ink-2">
        {waiting ? (
          <p>
            창이 뜨지 않았나요?{' '}
            <Button type="button" variant="link" size="sm" className={inline} onClick={open}>
              앱 다시 열기
            </Button>
          </p>
        ) : (
          <p>
            앱이 없나요?{' '}
            <Button type="button" variant="link" size="sm" className={inline} aria-disabled>
              WorkPass 앱 설치하기 (준비 중)
            </Button>
          </p>
        )}
        {link('다른 방법으로 확인', () => onLeave(true))}
      </div>
    </SignInShell>
  )
}
