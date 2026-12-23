import { ApiError, NetworkError } from '@/lib/api'

/**
 * One request of the sign-in, from the press to its end: how long it has been running, whether it can
 * be tried again, and what went wrong. Every sign-in screen uses this one clock, so slowness reads and
 * behaves the same everywhere. Free of React (see use-attempts.ts) so it can be tested on its own.
 *
 *   press → running → slow (2.5 s) → waiting (5.5 s: the control becomes the retry, the request goes on)
 *         → answered (the dots fill, at least 600 ms after the press) → the next step
 *         → done     (the whole sign-in is confirmed; the browser leaves after 0.7 s) → stuck (2.6 s: open it by hand)
 *         → failed   (no connection, or the server broke): the control becomes the retry
 *         → idle     (an answer that says no: a Refusal, shown at once)
 */

/** Milliseconds. */
export const SLOW_AFTER = 2500
export const RETRY_AFTER = 5500
/** A step never changes sooner than this after the press, whatever the answer: the same for every address. */
export const MINIMUM = 600
/** How long the dots take to fill once the answer is in. Part of the minimum. */
export const FILL = 380
/** How long "확인했어요" is on the screen before the browser goes on. */
export const CONFIRMED = 700
/** Still on the page this long after the browser was sent on: offer to open it by hand. */
export const STUCK_AFTER = 2600

export type Stage = 'idle' | 'running' | 'slow' | 'waiting' | 'answered' | 'failed' | 'done' | 'stuck'
export type Trouble = 'offline' | 'server'

/** An answer that says no. It is not a failure of the request, so there is no retry. */
export type RefusalDetail = {
  text: string
  /** `box`: under the button. `field`: at the field it is about. `note`: neutral, not an error. */
  place: 'box' | 'field' | 'note'
  /** Put the cursor back in the field (its content is gone). */
  focus?: boolean
  /** Seconds the server asks to wait. */
  wait?: number | null
  /** Names the kind of refusal next to the trace code, for "not allowed" answers only. */
  code?: string
  trace?: string | null
}

export type AttemptState = {
  /** The control that was pressed. */
  key: string | null
  stage: Stage
  /** Pressed again as a retry. */
  retried: boolean
  trouble: Trouble | null
  /** Failures in a row, over all controls, until the server answers. */
  failures: number
  /** The failed answer's trace code. */
  trace: string | null
  /** When it failed or was refused. */
  at: number | null
  refusal: RefusalDetail | null
  note: string | null
  /** A control the server asked to leave alone for a while. */
  cooldown: { key: string; seconds: number } | null
}

export const IDLE: AttemptState = {
  key: null, stage: 'idle', retried: false, trouble: null, failures: 0, trace: null, at: null, refusal: null, note: null, cooldown: null,
}

export class Refusal extends Error {
  readonly detail: RefusalDetail
  constructor(detail: RefusalDetail) {
    super(detail.text)
    this.name = 'Refusal'
    this.detail = detail
  }
}

/** Thrown inside an operation that was given up, so that nothing after it runs. */
export class Abandoned extends Error {
  constructor() {
    super('Abandoned')
    this.name = 'Abandoned'
  }
}

/** Did the request itself fail? An answer below 500 is an answer; the operation decides what it means. */
export function troubleOf(error: unknown): Trouble | null {
  if (error instanceof Refusal || error instanceof Abandoned) return null
  if (error instanceof NetworkError) return 'offline'
  if (error instanceof ApiError) return error.status >= 500 ? 'server' : null
  return 'server'
}

export type Clock = { now(): number; set(run: () => void, ms: number): unknown; clear(timer: unknown): void }

const browserClock: Clock = {
  now: () => Date.now(),
  set: (run, ms) => setTimeout(run, ms),
  clear: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
}

/** An operation. It may leave a neutral sentence behind when it ends. */
export type Outcome = void | { note: string }
export type Task = (attempt: Attempt) => Promise<Outcome>

const isBusyStage = (stage: Stage) => stage === 'running' || stage === 'slow' || stage === 'answered'

/** Everything but the pressed control is out of use. While waiting or failed, all of it can be used again. */
export function isBusy(state: AttemptState): boolean {
  return isBusyStage(state.stage)
}

/** One run of an operation. Everything it awaits goes through here, so giving it up stops it at once. */
export class Attempt {
  readonly retried: boolean
  private readonly owner: Attempts
  private readonly clock: Clock
  private readonly controller = new AbortController()
  private readonly pressedAt: number

  constructor(owner: Attempts, clock: Clock, retried: boolean) {
    this.owner = owner
    this.clock = clock
    this.retried = retried
    this.pressedAt = clock.now()
  }

  get signal(): AbortSignal {
    return this.controller.signal
  }

  abort(): void {
    this.controller.abort()
  }

  private check(): void {
    if (this.signal.aborted) throw new Abandoned()
  }

  /**
   * One network request (or one group of them), on the clock. With `repeat` it is sent a second time when
   * it turns slow; the first answer wins and the other is dropped. Only for requests that change nothing.
   */
  async request<T>(send: (signal: AbortSignal) => Promise<T>, { repeat = false }: { repeat?: boolean } = {}): Promise<T> {
    this.check()
    const value = await new Promise<T>((resolve, reject) => {
      const timers: unknown[] = []
      const sent: AbortController[] = []
      let open = 0
      let done = false
      const end = (finish: () => void) => {
        if (done) return
        done = true
        timers.forEach((timer) => this.clock.clear(timer))
        this.signal.removeEventListener('abort', giveUp)
        sent.forEach((controller) => controller.abort())
        finish()
      }
      const giveUp = () => end(() => reject(new Abandoned()))
      const go = () => {
        const controller = new AbortController()
        sent.push(controller)
        open += 1
        void (async () => send(controller.signal))().then(
          (answer) => end(() => resolve(answer)),
          (error: unknown) => {
            open -= 1
            // A copy that broke waits for the other one; an answer, even a no, settles it.
            if (open === 0 || troubleOf(error) === null) end(() => reject(error))
          },
        )
      }
      this.signal.addEventListener('abort', giveUp, { once: true })
      timers.push(
        this.clock.set(() => {
          this.owner.advance(this, 'slow')
          if (repeat) go()
        }, SLOW_AFTER),
        this.clock.set(() => this.owner.advance(this, 'waiting'), RETRY_AFTER),
      )
      go()
    })
    this.check()
    return value
  }

  /** Work that is not the server being slow: a browser dialog, another device, the device check. Never timed. */
  async untimed<T>(work: () => Promise<T>, note: string | null = null): Promise<T> {
    this.check()
    this.owner.quiet(this, note)
    try {
      const value = await work()
      this.check()
      return value
    } catch (error) {
      this.check()
      throw error
    } finally {
      if (note) this.owner.quiet(this, null)
    }
  }

  /** The answer is in: fill the dots, and let the step change no sooner than the minimum after the press. */
  async answered(): Promise<void> {
    await this.pause(this.pressedAt + MINIMUM - FILL - this.clock.now())
    this.owner.answered(this)
    await this.pause(FILL)
  }

  /** Go on with another operation under the same control. A retry from here on repeats only that one. */
  async next(task: Task): Promise<Outcome> {
    this.check()
    this.owner.continueWith(this, task)
    return task(this)
  }

  /**
   * The sign-in is confirmed. `shown` runs with the change to that state, no sooner than any other step,
   * and `go` sends the browser on once the person has had time to read it. With `atOnce` there was
   * nothing to confirm (the browser was signed in already), so it goes first.
   */
  async leaving(shown: () => void, go: () => void, { atOnce = false }: { atOnce?: boolean } = {}): Promise<never> {
    if (atOnce) go()
    await this.pause(this.pressedAt + MINIMUM - this.clock.now())
    this.owner.done(this, 'done')
    shown()
    if (!atOnce) {
      await this.pause(CONFIRMED)
      go()
    }
    await this.pause(STUCK_AFTER)
    this.owner.done(this, 'stuck')
    return this.hold()
  }

  /** Stay as we are until the page is gone. */
  async hold(): Promise<never> {
    this.check()
    return new Promise<never>((_, reject) => {
      this.signal.addEventListener('abort', () => reject(new Abandoned()), { once: true })
    })
  }

  private async pause(ms: number): Promise<void> {
    this.check()
    if (ms <= 0) return
    await new Promise<void>((resolve) => {
      const wake = () => {
        this.clock.clear(timer)
        this.signal.removeEventListener('abort', wake)
        resolve()
      }
      const timer = this.clock.set(wake, ms)
      this.signal.addEventListener('abort', wake, { once: true })
    })
    this.check()
  }
}

type Current = { attempt: Attempt; task: Task; release?: () => void }

/** The attempts of one screen: one at a time, and only the latest may change anything. */
export class Attempts {
  private readonly clock: Clock
  private state = IDLE
  private current: Current | null = null
  private cooling: unknown = null
  private readonly listeners = new Set<() => void>()

  constructor(clock: Clock = browserClock) {
    this.clock = clock
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  readonly snapshot = (): AttemptState => this.state

  /** Starts an operation; whatever ran before is given up. `release` runs once it can no longer be retried. */
  start(key: string, task: Task, release?: () => void): void {
    this.run(key, { task, release }, false)
  }

  /** Runs the waiting or failed operation again from its beginning. */
  retry(): void {
    const { current, state } = this
    if (!current || !state.key || isBusy(state)) return
    this.current = null
    current.attempt.abort()
    this.run(state.key, { task: current.task, release: current.release }, true)
  }

  /** A press on a control: its retry when it has become one, otherwise what the control does. */
  press(key: string, start: () => void): void {
    const { state } = this
    if (isBusy(state) || state.cooldown?.key === key) return
    if (state.key === key && (state.stage === 'waiting' || state.stage === 'failed')) this.retry()
    else start()
  }

  /** The person went another way (edited a field, chose something else): a late answer must do nothing. */
  abandon(): void {
    this.drop()
    const { failures, cooldown } = this.state
    if (this.state.stage !== 'idle' || this.state.refusal || this.state.note) this.set({ ...IDLE, failures, cooldown })
  }

  /** A neutral sentence with nothing running. */
  say(note: string): void {
    this.set({ ...this.state, refusal: null, note })
  }

  /** The screen is gone. */
  dispose(): void {
    this.drop()
    this.clock.clear(this.cooling)
    this.state = IDLE
  }

  private drop(): void {
    const { current } = this
    this.current = null
    current?.attempt.abort()
    current?.release?.()
  }

  private run(key: string, { task, release }: Omit<Current, 'attempt'>, retried: boolean): void {
    this.drop()
    const attempt = new Attempt(this, this.clock, retried)
    this.current = { attempt, task, release }
    const { failures, cooldown } = this.state
    this.set({ ...IDLE, key, stage: 'running', retried, failures, cooldown })
    task(attempt).then(
      (left) => this.settle(attempt, { ...IDLE, cooldown: this.state.cooldown, note: left?.note ?? null }),
      (error: unknown) => this.fail(attempt, key, error),
    )
  }

  private settle(attempt: Attempt, next: AttemptState): void {
    if (this.current?.attempt !== attempt) return
    this.drop()
    this.set(next)
  }

  private fail(attempt: Attempt, key: string, error: unknown): void {
    if (this.current?.attempt !== attempt || error instanceof Abandoned) return
    const trouble = troubleOf(error)
    const trace = error instanceof ApiError ? error.trace : null
    const at = this.clock.now()
    if (trouble) {
      // Kept for the retry; other requests of the same operation stop.
      attempt.abort()
      this.set({ ...IDLE, key, stage: 'failed', trouble, failures: this.state.failures + 1, trace: trouble === 'server' ? trace : null, at, cooldown: this.state.cooldown })
      return
    }
    const refusal: RefusalDetail = error instanceof Refusal ? error.detail : { text: (error as Error).message, place: 'box' }
    this.settle(attempt, refusal.place === 'note'
      ? { ...IDLE, refusal: { ...refusal }, note: refusal.text, cooldown: this.state.cooldown }
      : { ...IDLE, refusal: { ...refusal }, trace: refusal.trace ?? null, at, cooldown: this.state.cooldown })
    if (refusal.wait) this.cool(key, refusal.wait)
  }

  private cool(key: string, seconds: number): void {
    this.clock.clear(this.cooling)
    const until = this.clock.now() + seconds * 1000
    const tick = () => {
      const left = Math.ceil((until - this.clock.now()) / 1000)
      if (left > 0) {
        this.set({ ...this.state, cooldown: { key, seconds: left } })
        this.cooling = this.clock.set(tick, 1000)
      } else {
        // The message was about the wait, so it goes with it.
        const over = this.state.stage === 'idle' && Boolean(this.state.refusal?.wait)
        this.set({ ...this.state, ...(over ? { refusal: null } : {}), cooldown: null })
      }
    }
    tick()
  }

  /** Slower only: a stage reached stays until the answer, so the sentence does not come and go between two requests. */
  advance(attempt: Attempt, stage: 'slow' | 'waiting'): void {
    if (this.current?.attempt !== attempt || this.state.stage === 'waiting') return
    this.set({ ...this.state, stage })
  }

  quiet(attempt: Attempt, note: string | null): void {
    if (this.current?.attempt !== attempt) return
    this.set({ ...this.state, stage: 'running', note })
  }

  answered(attempt: Attempt): void {
    if (this.current?.attempt !== attempt) return
    this.set({ ...this.state, stage: 'answered', note: null, failures: 0 })
  }

  done(attempt: Attempt, stage: 'done' | 'stuck'): void {
    if (this.current?.attempt !== attempt) return
    this.set({ ...IDLE, stage })
  }

  continueWith(attempt: Attempt, task: Task): void {
    if (this.current?.attempt !== attempt) return
    this.current.release?.()
    this.current = { attempt, task }
  }

  private set(state: AttemptState): void {
    this.state = state
    this.listeners.forEach((listener) => listener())
  }
}
