import { ChevronRightIcon, CircleAlertIcon, RotateCwIcon, WifiOffIcon } from 'lucide-react'
import { useId } from 'react'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from 'cn'
import { CopyButton } from '@/components/copy-button'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { isBusy, type Attempts, type AttemptState, type Trouble } from '@/lib/attempt'
import { reportLine } from '@/lib/trace'

/** The danger box: fields point at it with aria-describedby. */
export const ALERT_ID = 'auth-alert'

const AGAIN = '다시 시도하기'
const TRYING_AGAIN = '다시 시도하는 중'
const SLOW = ['서버와 통신이 조금 느려지고 있어요.', '잠시만 기다려 주세요.']
const WAITING = ['아직 응답을 기다리고 있어요.', '바로 다시 시도할 수도 있어요.']
const TROUBLE: Record<Trouble, { title: string; text: string; icon: ReactNode }> = {
  offline: { title: '인터넷에 연결할 수 없어요', text: '연결을 확인한 뒤 다시 시도해 주세요.', icon: <WifiOffIcon /> },
  server: { title: '서버에 오류가 생겼어요', text: '잠시 후 다시 시도해 주세요.', icon: <CircleAlertIcon /> },
}

function troubleText(state: AttemptState, trouble: Trouble): string {
  return trouble === 'server' && state.failures > 1 ? '계속되면 관리자에게 문의하세요.' : TROUBLE[trouble].text
}

/** A server message as the box shows it: its first sentence in bold, the rest under it. */
function splitMessage(message: string): { title: string; text: string } {
  const at = message.indexOf('. ')
  return at < 0 ? { title: message.replace(/\.$/, ''), text: '' } : { title: message.slice(0, at), text: message.slice(at + 2) }
}

type ControlProps = { state: AttemptState; attempts: Attempts; name: string }

function modeOf(state: AttemptState, name: string) {
  const mine = state.key === name
  const busy = isBusy(state)
  const cooldown = state.cooldown?.key === name ? state.cooldown.seconds : 0
  return {
    hot: mine && busy,
    again: mine && (state.stage === 'waiting' || state.stage === 'failed'),
    waiting: mine && state.stage === 'waiting',
    failed: mine && state.stage === 'failed',
    cooldown,
    // Not `disabled`: that would drop the keyboard focus from the control that was just pressed.
    locked: busy || cooldown > 0,
  }
}

function AgainIcon({ turning, ...props }: { turning: boolean } & ComponentProps<typeof RotateCwIcon>) {
  return <RotateCwIcon {...props} className={cn(turning && 'auth-turn')} aria-hidden="true" />
}

/**
 * A button that sends something. While its request runs it shows a spinner; when the answer is late or
 * the request failed, the same button, in the same place, becomes the retry.
 */
export function ActionButton({
  state,
  attempts,
  name,
  icon,
  label,
  empty = false,
  onPress,
  ...props
}: ControlProps & {
  icon?: ReactNode
  label: string
  /** A required field is still empty, so there is nothing to send. A retry does not need the field. */
  empty?: boolean
  /** Left out for a submit button: the form's own handler presses it. */
  onPress?: () => void
} & Omit<ComponentProps<typeof Button>, 'name' | 'children' | 'onClick'>) {
  const mode = modeOf(state, name)
  return (
    <Button
      {...props}
      data-control={name}
      disabled={empty && !mode.hot && !mode.again}
      aria-disabled={mode.locked || undefined}
      data-hot={mode.hot || undefined}
      onClick={(event) => {
        if (mode.locked) event.preventDefault()
        else if (onPress) attempts.press(name, onPress)
      }}
    >
      {mode.hot ? (
        <Spinner data-icon="inline-start" />
      ) : mode.again ? (
        <AgainIcon turning={mode.waiting} data-icon="inline-start" />
      ) : icon ? (
        <span data-icon="inline-start">{icon}</span>
      ) : null}
      {mode.again ? AGAIN : mode.hot && state.retried ? TRYING_AGAIN : mode.cooldown ? `${mode.cooldown}초 후에 다시 시도` : label}
    </Button>
  )
}

/** A sign-in method as the list shows it. */
export type Method = { id: string; icon: ReactNode; label: string; description?: string; proceed: string; onPress: () => void }
type MethodRow = Omit<Method, 'proceed'> & { unavailable?: string }

/** The name a method's control has on the clock; the status area knows from it that the control speaks for itself. */
export const methodName = (id: string) => `method:${id}`

/** What a method says about its own request, in place of its description. */
function methodLine(state: AttemptState, mode: ReturnType<typeof modeOf>): { trouble: Trouble | null; line: string | null } {
  if (mode.failed && state.trouble) return { trouble: state.trouble, line: TROUBLE[state.trouble].title }
  if (mode.waiting) return { trouble: null, line: '아직 응답을 기다리고 있어요' }
  if (mode.hot && state.retried) return { trouble: null, line: TRYING_AGAIN }
  if (mode.cooldown) return { trouble: null, line: `${mode.cooldown}초 후에 다시 시도할 수 있어요` }
  return { trouble: null, line: null }
}

/**
 * The ways to confirm who it is: the recommended one as a card with its own button, the others under it
 * as one compact list. A late or failed request turns the pressed one itself into the retry.
 */
export function MethodList({ state, attempts, methods, recommended }: Omit<ControlProps, 'name'> & { methods: Method[]; recommended: string }) {
  const best = methods.find((method) => method.id === recommended) ?? methods[0]!
  const others = methods.filter((method) => method !== best)
  return (
    <div className="flex flex-col" data-slot="auth-methods">
      <RecommendedMethod state={state} attempts={attempts} method={best} marked={others.length > 0} />
      {others.length > 0 ? (
        <>
          <h2 id="auth-other-methods" className="mt-4 mb-2 pl-1.5 text-xs text-ink-2">다른 방법</h2>
          <ul aria-labelledby="auth-other-methods" className="overflow-hidden rounded-[16px] border">
            {others.map((method) => (
              <li key={method.id} className="not-first:border-t">
                <CompactMethod state={state} attempts={attempts} method={method} />
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  )
}

function RecommendedMethod({ state, attempts, method, marked }: Omit<ControlProps, 'name'> & { method: Method; marked: boolean }) {
  const name = methodName(method.id)
  const mode = modeOf(state, name)
  const { trouble, line } = methodLine(state, mode)
  const text = line ?? method.description
  const told = `auth-method-${method.id}`
  return (
    <section
      aria-label={method.label}
      data-failed={trouble ? true : undefined}
      className={cn('auth-recommended relative rounded-[20px] border-[1.5px] border-ink p-4', marked && 'mt-2 pt-5')}
    >
      {marked ? (
        <span className="absolute -top-[11.5px] left-4.5 flex h-[22px] items-center rounded-full bg-primary px-2.5 text-xs font-semibold text-on-primary">추천</span>
      ) : null}
      <div id={told} className={cn('mb-3.5 flex items-center gap-3', trouble && 'text-danger-text')}>
        <span aria-hidden="true" className="grid size-10.5 shrink-0 place-items-center rounded-[12px] bg-surface-2 [&_svg]:size-5.5">
          {trouble ? TROUBLE[trouble].icon : method.icon}
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-md leading-[1.4] font-semibold break-keep">{method.label}</span>
          {text ? <span className={cn('block text-[13px] leading-[1.45] break-keep', !trouble && 'text-ink-2')}>{text}</span> : null}
        </span>
      </div>
      <ActionButton state={state} attempts={attempts} name={name} label={method.proceed} aria-describedby={told} type="button" size="lg" className="w-full" onPress={method.onPress} />
    </section>
  )
}

export function MethodRows({ state, attempts, methods }: Omit<ControlProps, 'name'> & { methods: MethodRow[] }) {
  return (
    <div data-slot="auth-methods">
      <ul aria-label="인증 방법" className="rounded-[16px] border">
        {methods.map((method) => (
          <li key={method.id} className="not-first:border-t first:[&>button]:rounded-t-[15px] last:[&>button]:rounded-b-[15px]">
            <CompactMethod state={state} attempts={attempts} method={method} describe />
          </li>
        ))}
      </ul>
    </div>
  )
}

function CompactMethod({ state, attempts, method, describe }: Omit<ControlProps, 'name'> & { method: MethodRow; describe?: boolean }) {
  const labelId = useId()
  const descriptionId = useId()
  const name = methodName(method.id)
  const mode = modeOf(state, name)
  const unavailable = method.unavailable !== undefined
  const { trouble, line } = unavailable ? { trouble: null, line: null } : methodLine(state, mode)
  const text = method.unavailable ?? line ?? (describe ? method.description : undefined)
  const label = !unavailable && mode.again ? AGAIN : method.label
  return (
    <button
      type="button"
      data-slot="auth-method"
      data-control={name}
      data-failed={trouble ? true : undefined}
      data-hot={(!unavailable && mode.hot) || undefined}
      disabled={unavailable}
      aria-disabled={unavailable || mode.locked || undefined}
      aria-labelledby={describe ? labelId : undefined}
      aria-describedby={describe && text ? descriptionId : undefined}
      className="group/method flex min-h-13 w-full items-center gap-3 px-4 py-2 text-left transition-colors duration-(--dur-fast) ease-noon outline-none enabled:hover:bg-tint focus-visible:shadow-[inset_0_0_0_2px_var(--ring-color)]"
      onClick={() => {
        if (!unavailable) attempts.press(name, method.onPress)
      }}
    >
      <span aria-hidden="true" className={cn('flex size-5 shrink-0 items-center justify-center [&_svg]:size-4.5', trouble && 'text-danger-text', unavailable && 'text-ink-3')}>
        {trouble ? TROUBLE[trouble].icon : !unavailable && mode.waiting ? <AgainIcon turning /> : method.icon}
      </span>
      <span className={cn('min-w-0 flex-1', trouble ? 'text-danger-text' : unavailable ? 'text-ink-2' : 'text-ink')}>
        <span id={labelId} className="block text-sm leading-[1.4] font-medium break-keep">{label}</span>
        {text ? <span id={descriptionId} className={cn('block text-[13px] leading-[1.45] break-keep', !trouble && 'text-ink-2')}>{text}</span> : null}
      </span>
      {unavailable ? null : mode.hot ? (
        <Spinner />
      ) : mode.again ? null : (
        <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3 transition-[color,translate] duration-(--dur-fast) ease-noon group-hover/method:translate-x-0.5 group-hover/method:text-ink" />
      )}
    </button>
  )
}

/** The last screen: the server has said yes, and the browser is on its way to the application. */
export const ENTERING = { title: '기기를 인증하는 중이에요', description: '잠시만 기다려 주세요' }

export function EnteringSpinner() {
  return (
    <div aria-hidden="true" className="flex justify-center pt-16 text-ink-2">
      <Spinner className="size-7" />
    </div>
  )
}

/**
 * What the request is up to, in words, under the button. Slow and still waiting are plain sentences,
 * announced politely; a failure or a refusal is a danger box, announced at once. A method in
 * the list already says it itself, so for one it is here for screen readers only.
 */
export function AttemptStatus({ state, className }: { state: AttemptState; className?: string }) {
  const { stage, refusal, trouble } = state
  const lines = stage === 'slow' ? SLOW : stage === 'waiting' ? WAITING : state.note ? [state.note] : null
  const failed = stage === 'failed' && trouble ? { title: TROUBLE[trouble].title, text: troubleText(state, trouble) } : null
  const box = failed ?? (refusal?.place === 'box' ? splitMessage(refusal.text) : null)
  const quiet = Boolean(state.key?.startsWith(methodName(''))) && (stage === 'waiting' || Boolean(failed))
  const code = failed ? 'server_error' : refusal?.code
  const trace = state.trace && code && state.at ? (
    <div className="auth-trace">
      <span>
        추적 코드 <code>{state.trace}</code>
      </span>
      <CopyButton text={reportLine(code, state.trace, state.at)} label="추적 코드 복사" />
    </div>
  ) : null
  return (
    <div className={className} data-slot="auth-status">
      <div role="status" className={cn('text-center text-[13px] leading-[1.5] text-ink-2 break-keep', quiet && 'sr-only')}>
        {lines ? (
          <p key={lines[0]} className="auth-say">
            {lines.map((line) => (
              <span key={line} className="block">{line} </span>
            ))}
          </p>
        ) : null}
        {isBusy(state) && state.retried ? <span className="sr-only">{TRYING_AGAIN}이에요.</span> : null}
      </div>
      {box && quiet ? (
        <>
          <p role="alert" className="sr-only">{box.title}. {box.text}</p>
          {trace}
        </>
      ) : box ? (
        <Alert key={state.at} id={ALERT_ID} variant="destructive" className="auth-box auth-say">
          {failed && trouble ? TROUBLE[trouble].icon : <CircleAlertIcon />}
          <AlertTitle>{box.title}</AlertTitle>
          {box.text ? <AlertDescription>{box.text}</AlertDescription> : null}
          {trace}
        </Alert>
      ) : null}
    </div>
  )
}
