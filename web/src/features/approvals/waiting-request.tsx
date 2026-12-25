import { Link, useNavigate } from '@tanstack/react-router'
import { BellRingIcon } from 'lucide-react'
import { useEffect } from 'react'
import { Alert, AlertAction, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useWaitingHere, wasOpened } from './waiting'

const typing = () => document.activeElement?.matches('input, textarea, [contenteditable="true"]') ?? false

/**
 * On an approval device, a request that comes while WorkPass is open takes the person to it (/a) by itself. Once:
 * left unanswered, or come while something was being typed, it stays as a line above the page until it is over.
 */
export function WaitingRequest() {
  const waiting = useWaitingHere()
  const navigate = useNavigate()
  const id = waiting?.id
  useEffect(() => {
    if (id && !wasOpened(id) && !typing()) void navigate({ to: '/a' })
  }, [id, navigate])
  if (!waiting) return null
  return (
    <Alert variant="warning" role="status">
      <BellRingIcon />
      <AlertTitle>로그인 승인 요청이 기다리고 있어요</AlertTitle>
      <AlertAction>
        <Button size="sm" className="max-md:min-h-10" asChild>
          <Link to="/a">확인하기</Link>
        </Button>
      </AlertAction>
    </Alert>
  )
}
