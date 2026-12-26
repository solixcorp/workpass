import { useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { ShieldAlertIcon } from 'lucide-react'
import { useState } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FieldError } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { ADMIN_REAUTH_TEXT, clearAdminReauth, useAdminReauth } from '@/lib/admin-reauth'
import { signOutEverywhere, signOutSteps } from '@/lib/sign-out'

/**
 * An admin page asked for a newer sign-in. One dialog says so, however many requests failed; closing it leaves a notice
 * at the top of the page, so that what was typed can still be copied. "다시 로그인" signs out and comes back to this page.
 */
export function AdminReauth() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const needed = useAdminReauth()
  const [closed, setClosed] = useState(false)
  const [leaving, setLeaving] = useState(false)
  const [failed, setFailed] = useState(false)
  if (!needed) return null

  async function signInAgain() {
    if (leaving || !needed) return
    setLeaving(true)
    setFailed(false)
    try {
      await signOutEverywhere(signOutSteps(queryClient))
    } catch {
      setFailed(true)
      setLeaving(false)
      return
    }
    const path = needed.path
    queryClient.clear()
    clearAdminReauth()
    setClosed(false)
    setLeaving(false)
    await navigate({ to: '/login', search: { redirect: path }, replace: true })
  }

  const button = (
    <Button type="button" size="sm" disabled={leaving} onClick={() => void signInAgain()}>
      {leaving ? <Spinner data-icon="inline-start" /> : null}
      다시 로그인
    </Button>
  )

  return (
    <>
      {closed ? (
        <Alert variant="warning" role="alert">
          <ShieldAlertIcon />
          <AlertTitle>다시 로그인해 주세요</AlertTitle>
          <AlertDescription>
            {ADMIN_REAUTH_TEXT}
            {failed ? ' 로그아웃하지 못했어요. 연결을 확인하고 다시 시도하세요.' : ''}
            <span className="mt-2 flex">{button}</span>
          </AlertDescription>
        </Alert>
      ) : null}
      <Dialog open={!closed} onOpenChange={(open) => !open && !leaving && setClosed(true)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>다시 로그인해 주세요</DialogTitle>
            <DialogDescription>{ADMIN_REAUTH_TEXT}</DialogDescription>
          </DialogHeader>
          <p className="text-[13px] text-ink-2">저장하지 않은 입력은 다시 로그인하면 사라져요. 남겨 둘 내용이 있으면 먼저 '이 화면에 남기'를 눌러 복사해 두세요.</p>
          {failed ? <FieldError>로그아웃하지 못했어요. 연결을 확인하고 다시 시도하세요.</FieldError> : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={leaving} onClick={() => setClosed(true)}>
              이 화면에 남기
            </Button>
            {button}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
