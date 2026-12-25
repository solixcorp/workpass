import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useRef, useState } from 'react'
import { AuthShell } from '@/components/auth-shell'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { loginConfigQuery } from '@/lib/fingerprint'
import { sessionQuery } from '@/lib/queries'
import { canRetry, sendSignOutLink, signOutToken, type SignOutLinkState } from '@/lib/sign-out-link'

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
    description: '전에 이 링크로 모든 기기에서 로그아웃했어요. 그\u00a0뒤에 또 의심스러운 일이 있었다면 비밀번호를 바꾸세요.',
    action: PASSWORD,
  },
  invalid: {
    title: '로그아웃하지 못했어요',
    description: '링크가 만료됐거나 올바르지 않아요. 로그인한\u00a0뒤 보안의 내\u00a0기기에서 로그아웃하세요.',
    action: { label: '내 기기로 가기', href: '/security?view=devices' },
  },
  missing: {
    title: '링크를 다시 열어 주세요',
    description: '메일이나 문자에 있는 로그아웃 버튼을 다시 눌러 주세요.',
  },
  rate_limited: {
    title: '아직 로그아웃하지 못했어요',
    description: '요청이 많아 잠시 멈췄어요. 조금 뒤에 다시 시도해 주세요.',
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

/** A reload, or a phone that brings the tab back, has no token any more; the tab's history remembers how it ended. */
const ended = (): Shown => {
  const kept = (window.history.state as { signOut?: unknown } | null)?.signOut
  return kept === 'done' || kept === 'again' ? kept : 'missing'
}

/** An answer that comes at once would replace the wait before anyone has read it. */
const SHOWN_AT_LEAST = 700

/**
 * Where the button in a mail or message about a risky sign-in lands. That button was the decision, so
 * the page asks nothing: it signs the account out everywhere and leads on to a new password.
 */
export function SignOutPage() {
  const queryClient = useQueryClient()
  const config = useQuery(loginConfigQuery)
  const [token, setToken] = useState(() => signOutToken(window.location.hash))
  /** Null while the request is on its way. */
  const [result, setResult] = useState<Shown | null>(() => (token ? null : window.location.hash ? 'invalid' : ended()))
  const [step, setStep] = useState(0)
  /** The token that was sent by itself: an effect may run twice, the request must not. */
  const sent = useRef<string | null>(null)

  const send = useCallback(async (link: string) => {
    const [state] = await Promise.all([sendSignOutLink(link), new Promise((resolve) => setTimeout(resolve, SHOWN_AT_LEAST))])
    // Another link was opened in this tab meanwhile; its answer is the one to show.
    if (sent.current !== link) return
    // Whoever was signed in here is asked for again, not remembered.
    if (state === 'done' || state === 'again') {
      queryClient.removeQueries({ queryKey: sessionQuery.queryKey })
      window.history.replaceState({ ...window.history.state, signOut: state }, '')
    }
    setResult(state)
    setStep((current) => current + 1)
  }, [queryClient])

  useEffect(() => {
    // Out of the address bar and the history at once: a shared screen or a later visitor cannot reuse it.
    const hide = () => {
      if (window.location.hash) window.history.replaceState({ ...window.history.state, signOut: undefined }, '', window.location.pathname)
    }
    // Another such link opened in the same tab changes only the hash, and the page is not loaded again.
    const reopened = () => {
      if (!window.location.hash) return
      const next = signOutToken(window.location.hash)
      hide()
      sent.current = null
      setToken(next)
      setResult(next ? null : 'invalid')
      setStep((current) => current + 1)
    }
    hide()
    window.addEventListener('hashchange', reopened)
    return () => window.removeEventListener('hashchange', reopened)
  }, [])

  useEffect(() => {
    if (!token || result !== null || sent.current === token) return
    sent.current = token
    void send(token)
  }, [token, result, send])

  if (result === null) {
    return (
      <AuthShell title="모든 기기에서 로그아웃하고 있어요" step={step}>
        <div className="flex h-11 items-center justify-center text-ink-2">
          <Spinner className="size-5" />
          <span role="status" className="sr-only">모든 기기에서 로그아웃하고 있어요</span>
        </div>
      </AuthShell>
    )
  }

  const { title, description, action } = RESULT[result]
  return (
    <AuthShell
      title={title}
      description={description}
      step={step}
      // The answer was there before the card: its title takes the focus, as after any other step.
      entered={step > 0}
      // What happened is told even when the organization's name cannot be read.
      badge={step > 0 && config.isPending ? <></> : undefined}
    >
      {result !== 'missing' && canRetry(result) && token ? (
        <Button
          size="lg"
          className="w-full"
          onClick={() => {
            setResult(null)
            setStep((current) => current + 1)
            void send(token)
          }}
        >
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
