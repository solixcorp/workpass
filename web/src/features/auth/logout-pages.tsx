import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { AuthShell, AuthWait } from '@/components/auth-shell'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { sessionQuery } from '@/lib/queries'

/**
 * Where an app's "log out" lands. The server keeps the decision (a signed,
 * short-lived confirmation); this only asks the person and posts it back as
 * a plain form, so the provider's cookie travels with it. The session it ends
 * is always the one this browser holds, so that is the account shown.
 */
export function LogoutConfirmPage() {
  const session = useQuery(sessionQuery)
  if (session.isPending) return <AuthWait />
  const email = session.data?.user.email
  return (
    <AuthShell
      title="로그아웃할까요?"
      description={
        session.data === null ? '이 브라우저에 로그인된 계정이 없어요. 로그아웃을 누르면 앱의 요청을 마무리해요.' : '이 계정으로 로그인한 앱에서도 함께 로그아웃돼요.'
      }
      account={email ? { identifier: email } : undefined}
    >
      <form method="post" action="/api/auth/oauth2/end-session/confirm" className="flex flex-col gap-3">
        <Button type="submit" size="lg" className="w-full" name="action" value="confirm">
          로그아웃
        </Button>
        <Button type="button" variant="outline" size="lg" className="w-full" onClick={() => window.location.assign('/')}>
          취소
        </Button>
      </form>
    </AuthShell>
  )
}

export function LoggedOutPage() {
  const { error, redirect } = useSearch({ from: '/logged-out' })
  return (
    <AuthShell
      title={error ? '로그아웃하지 못했어요' : '로그아웃했어요'}
      description={
        error
          ? undefined
          : redirect === 'invalid'
            ? '앱이 요청한 이동 주소가 등록되어 있지 않아서 이 화면에 머물러요.'
            : '안전하게 로그아웃했어요.'
      }
    >
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>로그아웃 요청을 처리하지 못했어요. 로그아웃을 요청한 앱에서 다시 시도하세요.</AlertDescription>
        </Alert>
      ) : null}
      <Button type="button" size="lg" className="w-full" onClick={() => window.location.assign('/')}>
        다시 로그인
      </Button>
    </AuthShell>
  )
}
