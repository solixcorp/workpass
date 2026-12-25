import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { loginConfigQuery } from '@/lib/fingerprint'
import { sessionQuery } from '@/lib/queries'
import { shortCodeKind, type ShortCodeKind } from '@/lib/short-code'
import { canRetry, sendShortSignOut, shortCodeAtStart, type SignOutLinkState } from '@/lib/sign-out-link'

const PASSWORD = { label: '비밀번호 바꾸기', href: '/security?view=password' }

/** \u00a0 keeps two words that belong together on one line. */
type Shown = SignOutLinkState | 'missing'

const RESULT: Record<Shown, { title: string; description: string; action?: { label: string; href: string } }> = {
  done: {
    title: '모든 기기에서 로그아웃했어요',
    description: '누군가 아직 비밀번호를 알고 있을 수 있어요. 다시 로그인해서 지금 비밀번호를 바꾸세요.',
    action: PASSWORD,
  },
  again: {
    title: '이미 로그아웃했어요',
    description: '메일이나 문자의 링크로 모든 기기에서 로그아웃했어요. 그\u00a0뒤에 또 의심스러운 일이 있었다면 비밀번호를 바꾸세요.',
    action: PASSWORD,
  },
  invalid: {
    title: '로그아웃하지 못했어요',
    description: '링크가 만료됐거나 올바르지 않아요. 로그인한\u00a0뒤 보안의 내\u00a0기기에서 로그아웃하세요.',
    action: { label: '내 기기로 가기', href: '/security?view=devices' },
  },
  missing: {
    title: '링크를 다시 열어 주세요',
    description: '문자에 있는 링크를 다시 눌러 주세요.',
  },
  rate_limited: {
    title: '아직 로그아웃하지 못했어요',
    description: '요청이 많아 잠시 멈췄어요. 조금 뒤에 다시 시도하거나 메일로 받은 링크를 눌러 주세요.',
  },
  // The sessions may have ended before the rest of it failed, so it does not say that nothing happened.
  unavailable: {
    title: '로그아웃을 마치지 못했어요',
    description: '서버에 오류가 생겼어요. 잠시 후 다시 시도해 주세요. 계속 안 되면 로그인해서 비밀번호를 바꾸세요.',
  },
  offline: {
    title: '로그아웃했는지 확인하지 못했어요',
    description: '서버에서 답을 받지 못했어요. 인터넷\u00a0연결을 확인한 뒤 다시 시도해 주세요. 계속 안 되면 로그인해서 비밀번호를 바꾸세요.',
  },
}

/** Shown for any code before it is sent, so the page tells nothing of whether it exists. */
const ASK: Record<ShortCodeKind, { title: string; description: string }> = {
  sign_out: {
    title: '모든 기기에서 로그아웃할까요?',
    description: '내가 하지 않은 로그인이라면 그\u00a0기기도 함께 로그아웃돼요.',
  },
  password: {
    title: '비밀번호를 바꿀까요?',
    description: '내가 하지 않은 로그인이라면 다른 사람이 비밀번호를 알고 있어요. 로그인해서 바꾸세요.',
  },
}

/** A reload has no code any more; the tab's history remembers how it ended. */
const ended = (): Shown => {
  const kept = (window.history.state as { signOut?: unknown } | null)?.signOut
  return kept === 'done' || kept === 'again' ? kept : 'missing'
}

/** An answer that comes at once would replace the wait before anyone has read it. */
const SHOWN_AT_LEAST = 700

/**
 * Where the link in a text message about a risky sign-in lands, `/t/<code>`. Message apps and scanners
 * open links by themselves and the short code could be guessed, so nothing happens until the button is
 * pressed. The code left the address bar before the page was drawn (lib/sign-out-link.ts).
 */
export function ShortSignOutPage() {
  const queryClient = useQueryClient()
  const config = useQuery(loginConfigQuery)
  const [code] = useState(() => shortCodeAtStart?.code ?? null)
  /** `ask` until the button is pressed, null while the request is on its way. */
  const [result, setResult] = useState<Shown | 'ask' | null>(() => (code ? 'ask' : shortCodeAtStart ? 'invalid' : ended()))
  const [step, setStep] = useState(0)

  const send = async (link: string) => {
    setResult(null)
    setStep((current) => current + 1)
    const [state] = await Promise.all([sendShortSignOut(link), new Promise((resolve) => setTimeout(resolve, SHOWN_AT_LEAST))])
    // Whoever was signed in here is asked for again, not remembered.
    if (state === 'done' || state === 'again') {
      queryClient.removeQueries({ queryKey: sessionQuery.queryKey })
      window.history.replaceState({ ...window.history.state, signOut: state }, '')
    }
    setResult(state)
    setStep((current) => current + 1)
  }

  if (result === null) {
    return (
      <AuthShell title="모든 기기에서 로그아웃하고 있어요" step={step} entered>
        <div className="flex h-11 items-center justify-center text-ink-2">
          <Spinner className="size-5" />
          <span role="status" className="sr-only">모든 기기에서 로그아웃하고 있어요</span>
        </div>
      </AuthShell>
    )
  }

  if (result === 'ask' && code) {
    const kind = shortCodeKind(code)
    const signOut = (
      <Button size="lg" variant={kind === 'password' ? 'outline' : 'default'} className="w-full" onClick={() => void send(code)}>
        {kind === 'password' ? '모든 기기에서 로그아웃' : '모두 로그아웃'}
      </Button>
    )
    return (
      <AuthShell title={ASK[kind].title} description={ASK[kind].description} step={step}>
        {kind === 'password' ? (
          <div className="flex flex-col gap-2">
            <Button size="lg" className="w-full" asChild>
              {/* A full load: the sign-in and the password screen start fresh. */}
              <a href={PASSWORD.href}>{PASSWORD.label}</a>
            </Button>
            {signOut}
          </div>
        ) : (
          signOut
        )}
      </AuthShell>
    )
  }

  const { title, description, action } = RESULT[result === 'ask' ? 'missing' : result]
  return (
    <AuthShell
      title={title}
      description={description}
      step={step}
      entered={step > 0}
      // What happened is told even when the organization's name cannot be read.
      badge={step > 0 && config.isPending ? <></> : undefined}
    >
      {result !== 'ask' && result !== 'missing' && canRetry(result) && code ? (
        <Button size="lg" className="w-full" onClick={() => void send(code)}>
          다시 시도하기
        </Button>
      ) : null}
      {action ? (
        <Button size="lg" className="w-full" asChild>
          {/* A full load: nothing this page's session left behind goes along. */}
          <a href={action.href}>{action.label}</a>
        </Button>
      ) : null}
    </AuthShell>
  )
}
