import { BugIcon, ChevronDownIcon, XIcon } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useReducer, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { CopyButton } from '@/components/copy-button'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { apiFetch } from '@/lib/api'
import type { Stage } from '@/lib/attempt'
import { sessionQuery } from '@/lib/queries'
import { lastCode, readAccounts, resetTries, totp, type DebugAccount } from './accounts'
import { AFTERS, controlsOn, fieldOn, opOf, OUTCOMES, press, PROVES, SPEED_LABELS } from './controls'
import { installDebugServer } from './install'
import { debugLink, type DebugStep } from './link'
import { PROVIDER, screen, secondFactor, type After, type Op, type ScreenKey } from './server'

const server = installDebugServer()

const STAGES: Record<Stage, string> = {
  idle: '입력 대기', running: '요청 중', slow: '느려짐', waiting: '응답 대기 (다시 시도 가능)', answered: '응답 도착', failed: '요청 실패', done: '로그인됨', stuck: '로그인됨 (안 넘어감)',
}
const STEPS = { load: '처음 불러오기', second: '2차 인증', enroll: '보안 방법 등록', done: '기기 인증 중' }

/** A step, and what is pressed on it at once to reach the state behind it. */
type Jump = { label: string; step: (account: string) => DebugStep; press?: [control: string, op: Op] }
const at = (label: string, key: ScreenKey, more: Partial<DebugStep> = {}): Jump => ({ label, step: (account) => ({ screen: screen(key, account), provider: null, ...more }) })
const second = (label: string, ...keys: Parameters<typeof secondFactor>): Jump => at(label, 'password', { second: secondFactor(...keys), signedIn: true })
const sent = (label: string, key: 'sms' | 'email'): Jump => ({ ...second(label, key), press: [`second-factor:${key}:send`, 'second-send'] })

const JUMPS: [group: string, Jump[]][] = [
  ['로그인', [
    at('첫 화면', 'first'), at('위치 확인', 'location'), at('방법 목록', 'list'), at('외부 계정 추천', 'list', { provider: PROVIDER }), at('비밀번호', 'password'), at('패스키', 'passkey'),
    at('OTP (시도 많음)', 'otp', { passwordRight: false }), at('OTP (위험한 기기)', 'otp', { passwordRight: true }),
  ]],
  ['코드로 로그인', [at('이메일 보내기', 'email'), at('이메일 코드 입력', 'emailCode'), at('문자 보내기', 'sms'), at('문자 코드 입력', 'smsCode')]],
  ['2차 인증', [
    second('방법 목록'), second('인증 앱', 'totp'), second('문자 번호 확인', 'sms'), sent('문자 코드 입력', 'sms'), second('이메일 주소 확인', 'email'), sent('이메일 코드 입력', 'email'),
    second('패스키', 'passkey'), second('Duo 푸시', 'duo_push'), second('보안 토큰', 'hotp'), second('백업 코드', 'backup_code'), at('보안 방법 등록', 'password', { enroll: true, signedIn: true }),
  ]],
  ['시작과 끝', [at('처음 불러오기', 'first', { then: 'load' }), at('기기 인증 중', 'password', { signedIn: true, then: 'finish' })]],
]

const PAGES: [address: string, label: string][] = [
  ['/error?code=request_expired', '요청 만료'], ['/error?code=access_denied', '접근 거부'], ['/error?code=invalid_request', '잘못된 요청'], ['/error?code=app_misconfigured', '앱 설정 오류'], ['/error?code=server_error', '서버 오류'],
  ['/logout', '로그아웃 확인'], ['/logged-out', '로그아웃됨'], ['/activate', '계정 활성화'], ['/verify-device', '기기 확인'],
]

/** The floating panel: what the sign-in is doing, every answer it can get, every step it has. */
export default function DebugPanel() {
  const [, redraw] = useReducer((count: number) => count + 1, 0)
  const [open, setOpen] = useState(() => window.innerWidth >= 1000)
  const [runs, setRuns] = useState(true)
  const [accounts, setAccounts] = useState<DebugAccount[]>([])
  const [said, setSaid] = useState<string | null>(null)
  const panel = useRef<HTMLElement>(null)
  const { page } = debugLink
  const queryClient = useQueryClient()

  useEffect(() => {
    debugLink.listeners.add(redraw)
    // The second factor and the enrolment keep their steps to themselves, so the page itself is read.
    let timer: ReturnType<typeof setTimeout> | undefined
    const observer = new MutationObserver(() => {
      clearTimeout(timer)
      timer = setTimeout(redraw, 40)
    })
    observer.observe(document.getElementById('root')!, { childList: true, subtree: true })
    void readAccounts().then(setAccounts)
    return () => {
      debugLink.listeners.delete(redraw)
      observer.disconnect()
      clearTimeout(timer)
    }
  }, [])

  // A dialog of the page closes on a press outside it and pulls the focus back; the panel is no outside.
  useEffect(() => {
    const own = panel.current
    const keep = (event: Event) => event.stopPropagation()
    const events = ['pointerdown', 'mousedown', 'focusin']
    events.forEach((event) => own?.addEventListener(event, keep))
    return () => events.forEach((event) => own?.removeEventListener(event, keep))
  }, [open])

  const account = page?.account || accounts[0]?.email || 'tester@example.com'

  async function answer(op: Op, outcome: string, control: string) {
    setSaid(null)
    server.set({ armed: { op, outcome } })
    if (runs) await press(document, control)
  }

  async function jump(to: Jump) {
    setSaid(null)
    const step = to.step(account)
    server.begin(account, step.enroll)
    page?.open(step)
    if (!to.press) return
    await new Promise((resolve) => setTimeout(resolve, 80))
    const [control, op] = to.press
    server.set({ armed: { op, outcome: 'ok' } })
    await press(document, control, op === 'second-send' && control.includes('email') ? account : undefined)
  }

  /** Types what this account would type here, and goes on. */
  async function fill(user: DebugAccount) {
    setSaid(null)
    const field = fieldOn(document)
    if (!field) return setSaid('지금 화면에는 입력할 칸이 없어요. 방법을 먼저 고르세요.')
    const app = page?.action === 'authenticator-code' || field.name === 'second-factor:totp'
    const values = {
      email: user.email,
      password: user.password,
      last4: user.phone?.slice(-4),
      code: app ? user.totp && (await totp(user.totp)) : await lastCode(user.email),
      text: undefined,
    }
    const value = values[field.kind]
    if (!value) return setSaid(app ? '이 계정에는 인증 앱이 없어요.' : field.kind === 'code' ? '이 계정으로 최근에 온 이메일 코드가 없어요.' : '이 계정에는 여기에 넣을 값이 없어요.')
    await press(document, field.name, value)
  }

  async function signOut() {
    await apiFetch('/api/auth/sign-out', { method: 'POST', body: '{}' }).catch(() => undefined)
    window.location.assign('/')
  }

  if (!open) {
    return createPortal(
      <Button type="button" variant="secondary" className="pointer-events-auto fixed right-4 bottom-4 z-[80] shadow-md" onClick={() => setOpen(true)}>
        <BugIcon data-icon="inline-start" />
        디버그
      </Button>,
      document.body,
    )
  }

  const controls = page && page.step !== 'load' ? controlsOn(document) : []
  const live = controls.map((control) => ({ ...control, op: opOf(control.name, page?.action ?? null) }))
  const heading = document.querySelector('.auth-page h1')?.textContent
  const armed = server.armed && OUTCOMES[server.armed.op].find(([value]) => value === server.armed?.outcome)?.[1]

  return createPortal(
    <aside
      ref={panel}
      aria-label="로그인 디버그"
      data-slot="debug-panel"
      className="pointer-events-auto fixed right-3 bottom-3 z-[80] flex max-h-[60svh] w-[min(340px,calc(100vw-24px))] flex-col overflow-hidden rounded-[16px] border bg-surface text-[13px] text-ink shadow-md min-[1000px]:top-3 min-[1000px]:max-h-none"
    >
      <header className="flex items-center gap-2 border-b py-2 pr-2 pl-4">
        <h2 className="flex-1 text-sm font-semibold">디버그</h2>
        <span className="text-xs text-ink-2">{server.simulated ? '가상 응답' : '실제 서버'}</span>
        <Button type="button" variant="ghost" size="icon-sm" aria-label="접기" onClick={() => setOpen(false)}><ChevronDownIcon /></Button>
        <Button type="button" variant="ghost" size="icon-sm" aria-label="디버그 끄기" onClick={() => window.location.assign('/?debug=0')}><XIcon /></Button>
      </header>

      <div className="flex min-h-0 flex-col gap-5 overflow-y-auto px-4 py-4">
        {page ? (
          <section className="flex flex-col gap-1.5">
            <p className="text-sm font-medium break-keep">{page.step === 'idx' ? heading : STEPS[page.step]}</p>
            <p className="text-ink-2">{STAGES[page.state.stage]}{page.account ? ` · ${page.account}` : ''}</p>
            {server.left ? <p className="text-ink-2 wrap-anywhere">실제라면 이 주소로 이동해요: {server.left}</p> : null}
            {server.simulated ? (
              <Button type="button" variant="outline" size="sm" className="mt-1 self-start" onClick={() => window.location.reload()}>실제 서버로 돌아가기</Button>
            ) : null}
          </section>
        ) : (
          <section className="flex flex-col items-start gap-2">
            <p className="text-ink-2">지금은 로그인 화면이 아니에요.</p>
            <Button type="button" size="sm" onClick={() => void signOut()}>로그아웃하고 로그인 화면 열기</Button>
            {window.location.pathname === '/logout' ? (
              <Button type="button" variant="outline" size="sm" onClick={() => queryClient.setQueryData(sessionQuery.queryKey, { user: { email: account } } as never)}>
                로그인된 계정이 있는 것처럼 보기
              </Button>
            ) : null}
          </section>
        )}

        {accounts.length > 0 ? (
          <Section title="테스트 계정" hint="지금 칸을 채우고 다음으로 넘어가요. 인증 앱과 이메일 코드도 채워요.">
            <ul className="flex flex-col gap-2">
              {accounts.map((user) => (
                <li key={user.email} className="flex items-center gap-2">
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium" title={user.email}>{user.email}</span>
                    <span className="block text-xs text-ink-2">{user.note}</span>
                  </span>
                  <CopyButton text={user.password} label={`${user.email} 비밀번호 복사`} />
                  <Button type="button" variant="outline" size="sm" disabled={!page} onClick={() => void fill(user)}>채우기</Button>
                </li>
              ))}
            </ul>
            <Button type="button" variant="outline" size="sm" className="self-start" onClick={() => void resetTries().then((ok) => setSaid(ok ? '시도 횟수를 지웠어요.' : '시도 횟수를 지우지 못했어요.'))}>
              시도 횟수 초기화
            </Button>
          </Section>
        ) : null}
        {said ? <p role="status" className="text-ink-2">{said}</p> : null}

        {page ? (
          <>
            <Section title="이 화면에서 해 보기" hint="고른 답이 오도록 하고 버튼을 눌러요. 빈칸은 알아서 채워요.">
              {live.length === 0 ? <p className="text-ink-2">지금 누를 수 있는 것이 없어요.</p> : null}
              {live.map(({ name, label, op }) => (
                <div key={name} className="flex flex-col gap-1.5">
                  <h4 className="text-xs text-ink-2">{label}</h4>
                  <div className="flex flex-wrap gap-1.5">
                    {op ? OUTCOMES[op].map(([value, text]) => (
                      <Chip key={value} pressed={server.armed?.op === op && server.armed.outcome === value} onClick={() => void answer(op, value, name)}>{text}</Chip>
                    )) : <Chip onClick={() => void press(document, name)}>열기</Chip>}
                  </div>
                </div>
              ))}
              {armed ? (
                <p className="flex items-center gap-2">
                  <span className="flex-1">다음 요청에 쓸 답: {armed}</span>
                  <Button type="button" variant="outline" size="xs" onClick={() => server.set({ armed: null })}>취소</Button>
                </p>
              ) : null}
              <label className="flex w-fit cursor-pointer items-center gap-2">
                <Checkbox checked={runs} onCheckedChange={(checked) => setRuns(checked === true)} />
                고르면 바로 실행
              </label>
              <label className="flex items-center gap-2">
                <span className="shrink-0">로그인에 성공하면</span>
                <select
                  className="h-7.5 min-w-0 flex-1 rounded-full border bg-surface px-3 outline-none focus-visible:shadow-(--focus-ring)"
                  value={server.after}
                  onChange={(event) => server.set({ after: event.target.value as After })}
                >
                  {AFTERS.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
                </select>
              </label>
              {live.some(({ op }) => op && PROVES.has(op)) && !server.simulated ? <p className="text-xs text-ink-2">위에서 성공을 골랐을 때만 적용돼요. 실제 로그인은 서버가 정해요.</p> : null}
            </Section>

            <Section title="응답 속도">
              <div className="flex flex-wrap gap-1.5">
                {SPEED_LABELS.map(([value, text]) => <Chip key={value} pressed={server.speed === value} onClick={() => server.set({ speed: value })}>{text}</Chip>)}
              </div>
            </Section>

            <Section title="화면 열기" hint="실제 서버와 계정 없이 화면만 바로 열어요.">
              {JUMPS.map(([group, jumps]) => (
                <div key={group} className="flex flex-col gap-1.5">
                  <h4 className="text-xs text-ink-2">{group}</h4>
                  <div className="flex flex-wrap gap-1.5">
                    {jumps.map((entry) => <Chip key={entry.label} onClick={() => void jump(entry)}>{entry.label}</Chip>)}
                  </div>
                </div>
              ))}
            </Section>
          </>
        ) : null}

        <Section title="다른 페이지">
          <div className="flex flex-wrap gap-1.5">
            {PAGES.map(([address, label]) => <Chip key={address} onClick={() => window.location.assign(address)}>{label}</Chip>)}
          </div>
        </Section>
      </div>
    </aside>,
    document.body,
  )
}

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        {hint ? <p className="text-xs text-ink-2 break-keep">{hint}</p> : null}
      </div>
      {children}
    </section>
  )
}

function Chip({ pressed, onClick, children }: { pressed?: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <Button type="button" size="xs" variant={pressed ? 'default' : 'outline'} aria-pressed={pressed} onClick={onClick}>
      {children}
    </Button>
  )
}
