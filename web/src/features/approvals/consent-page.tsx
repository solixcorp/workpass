import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { AuthShell, AuthWait, SignInShell } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { throughCheck } from '@/lib/app-opening'
import { IDLE } from '@/lib/attempt'
import { loginConfigQuery } from '@/lib/fingerprint'
import { ScopeList } from './scope-list'

type ConsentContext = {
  allowed: boolean
  application: { name: string; description: string | null; icon: string | null }
  scopes: string[]
  account: { name: string; email: string }
}

/** The signed request from the authorization endpoint, exactly as it arrived. */
const oauthQuery = () => new URLSearchParams(window.location.search).toString()

/**
 * Asks whether an app may sign the person in and what it may read. The query
 * is signed by the server and sent back untouched, so nothing here can change
 * what is being approved.
 */
export function ConsentPage() {
  const [failure, setFailure] = useState<string | null>(null)
  const config = useQuery(loginConfigQuery)
  const context = useQuery({
    queryKey: ['consent', window.location.search],
    queryFn: () => apiFetch<ConsentContext>(`/api/consent/context?${oauthQuery()}`),
    retry: false,
  })

  const decide = useMutation({
    mutationFn: async (accept: boolean) => {
      const result = await throughCheck(apiFetch<{ redirectURI?: string; url?: string }>('/api/auth/oauth2/consent', {
        method: 'POST',
        // The page shows scopes only. Omitting claims would also approve unseen UserInfo claims.
        body: JSON.stringify({ oauth_query: oauthQuery(), accept, scope: (context.data?.scopes ?? []).join(' '), claims: {} }),
      }))
      const target = result.redirectURI ?? result.url
      if (!target) throw new Error('no target')
      return target
    },
    // Replaced, so that back from the app does not land on a request that was already answered.
    onSuccess: (target) => window.location.replace(target),
    onError: (error) =>
      setFailure(
        error instanceof ApiError && error.status === 403
          ? '이 로그인 요청은 계속할 수 없어요.'
          : error instanceof ApiError && error.status === 401
            ? '로그인이 끝났어요. 앱에서 다시 시작하세요.'
            : '이 로그인 요청을 처리할 수 없어요. 앱에서 새 요청을 시작하세요.',
      ),
  })

  if (context.isPending) return <AuthWait />
  if (context.error) {
    const signedOut = context.error instanceof ApiError && context.error.status === 401
    return (
      <AuthShell
        title="계속할 수 없어요"
        description={signedOut ? '로그인 상태가 아니에요. 앱으로 돌아가 다시 로그인하세요.' : '이 로그인 요청을 처리할 수 없어요. 앱에서 새 요청을 시작하세요.'}
      >
        <HomeButton />
      </AuthShell>
    )
  }

  const { application, scopes, account, allowed } = context.data
  const shell = { organization: config.data?.organization, app: application, account: { identifier: account.email } }
  if (!allowed) {
    return (
      <SignInShell {...shell} state={IDLE} title="이 앱을 쓸 권한이 없어요" destination={application.name} description="필요하면 관리자에게 요청하세요.">
        <HomeButton />
      </SignInShell>
    )
  }

  return (
    <SignInShell
      {...shell}
      state={decide.isPending ? { ...IDLE, stage: 'running' } : IDLE}
      title="이 앱에 로그인할까요?"
      destination={application.name}
      description={application.description ?? undefined}
    >
      <section className="flex flex-col gap-3 rounded-lg border p-4">
        <h2 className="text-sm font-semibold text-ink">이 앱이 요청하는 권한</h2>
        <ScopeList scopes={scopes} />
      </section>
      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      <div className="flex flex-col gap-2">
        <Button size="lg" className="w-full" disabled={decide.isPending} onClick={() => { setFailure(null); decide.mutate(true) }}>
          {decide.isPending && decide.variables ? <Spinner data-icon="inline-start" /> : null}
          허용하고 계속
        </Button>
        <Button variant="outline" size="lg" className="w-full" disabled={decide.isPending} onClick={() => { setFailure(null); decide.mutate(false) }}>
          허용하지 않음
        </Button>
      </div>
    </SignInShell>
  )
}

function HomeButton() {
  return (
    <Button type="button" size="lg" className="w-full" onClick={() => window.location.assign('/')}>
      WorkPass 홈으로
    </Button>
  )
}
