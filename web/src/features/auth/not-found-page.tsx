import { Link } from '@tanstack/react-router'
import { AuthShell } from '@/components/auth-shell'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'

const TITLE = '페이지를 찾을 수 없어요'
const TEXT = '주소가 바뀌었거나 잘못 입력됐을 수 있어요.'

/** An address nothing answers to. The home page starts a sign-in of its own when nobody is signed in. */
export function NotFoundPage() {
  return (
    <AuthShell title={TITLE} description={TEXT}>
      <Button type="button" size="lg" className="w-full" onClick={() => window.location.assign('/')}>
        WorkPass 홈으로
      </Button>
    </AuthShell>
  )
}

/** The same inside the console, whose navigation stays. */
export function NotFoundInConsole() {
  return (
    <Empty>
      <EmptyHeader>
        <EmptyTitle>{TITLE}</EmptyTitle>
        <EmptyDescription>{TEXT}</EmptyDescription>
      </EmptyHeader>
      <Button variant="outline" asChild>
        <Link to="/admin">관리자 홈으로</Link>
      </Button>
    </Empty>
  )
}
