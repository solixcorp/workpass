import { useNavigate, useParams, useRouter } from '@tanstack/react-router'
import { ChevronLeftIcon } from 'lucide-react'
import { cn } from 'cn'
import { Button } from '@/components/ui/button'
import { TOUCH } from '@/features/portal/touch'
import { AddressReportView } from './address-body'

const PAGE = cn('mx-auto flex w-full max-w-4xl flex-col gap-5 pt-6', TOUCH)

/** Back to wherever the address was opened from: an audit record, a person, a sign-in. */
export function BackButton() {
  const router = useRouter()
  const navigate = useNavigate()
  return (
    <Button
      variant="ghost"
      size="sm"
      className="-ml-2.5 w-fit text-ink-2 max-md:min-h-10"
      onClick={() => (window.history.length > 1 ? router.history.back() : void navigate({ to: '/admin' }))}
    >
      <ChevronLeftIcon data-icon="inline-start" />
      이전 화면
    </Button>
  )
}

/** One address in full (/admin/network/:ip). */
export function AddressPage() {
  const { ip } = useParams({ strict: false }) as { ip: string }
  return (
    <div className={PAGE}>
      <div className="flex flex-col gap-2">
        <BackButton />
        <h1 className="font-mono text-2xl leading-tight font-semibold tracking-[-0.02em] break-all text-ink">{ip}</h1>
        <p className="text-[13px] text-ink-2">이 주소의 정보와 우리 로그인 기록이에요. 관리자만 볼 수 있어요.</p>
      </div>
      <AddressReportView ip={ip} />
    </div>
  )
}
