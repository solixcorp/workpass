import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { HourglassIcon, ShieldCheckIcon, ShieldAlertIcon } from 'lucide-react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { AuditView } from '@/features/audit/audit-view'
import { apiFetch } from '@/lib/api'

/** The newer fields are optional so an older server's answer still reads correctly. */
type Verification = {
  verified: boolean
  entries: number
  legacyEntries: number
  firstProblem: unknown
  complete?: boolean
  checkedThrough?: number
  nextAfter?: number | null
  totalEntries?: number
  unsealedEntries?: number
}

const count = (value: number) => value.toLocaleString('ko-KR')

/**
 * Re-checks every recorded event. A large log is checked in passes: each pass
 * says how far it got, and only a finished pass with nothing out of place is
 * reported as intact.
 */
function useChainCheck() {
  // Rows checked across the passes of the current run.
  const [checked, setChecked] = useState(0)
  const check = useMutation({
    mutationFn: async (after: number) => {
      const query = after > 0 ? `?after=${after}` : ''
      return { after, verification: (await apiFetch<{ verification: Verification }>(`/api/admin/audit-events/verify${query}`)).verification }
    },
    onSuccess: ({ after, verification }) => setChecked((previous) => (after > 0 ? previous : 0) + verification.entries),
  })
  return { check, checked }
}

/** Kept in the page, not in the dialog, so closing it does not lose a long check. */
function ChainCheck({ check, checked }: ReturnType<typeof useChainCheck>) {
  const result = check.data?.verification
  // A pass that stopped on its budget names where to continue; a real problem does not.
  const unfinished = result && !result.verified && typeof result.nextAfter === 'number'
  return (
    <div className="flex flex-col gap-3">
      <Button className="self-start" disabled={check.isPending} onClick={() => check.mutate(0)}>
        {check.isPending ? <Spinner data-icon="inline-start" /> : <ShieldCheckIcon data-icon="inline-start" />}
        {result ? '처음부터 다시 확인' : '지금 확인'}
      </Button>
      {check.isError ? (
        <Alert variant="destructive">
          <AlertDescription>확인하지 못했어요. 잠시 뒤에 다시 시도하세요.</AlertDescription>
        </Alert>
      ) : result ? (
        result.verified ? (
          <Alert variant="success">
            <ShieldCheckIcon />
            <AlertTitle>기록이 그대로예요</AlertTitle>
            <AlertDescription>
              {count(checked)}건을 모두 확인했고 어긋난 곳이 없어요.
              {result.unsealedEntries ? ` 그중 마지막 서명 뒤에 쌓인 ${count(result.unsealedEntries)}건은 아직 서명 전이라 지문으로만 확인했어요.` : ''}
              {result.legacyEntries > 0 ? ` 지문을 남기기 전에 쌓인 ${count(result.legacyEntries)}건은 확인 대상이 아니에요.` : ''}
            </AlertDescription>
          </Alert>
        ) : unfinished ? (
          <Alert>
            <HourglassIcon />
            <AlertTitle>아직 다 확인하지 못했어요</AlertTitle>
            <AlertDescription className="flex flex-col items-start gap-3">
              <span>
                기록이 많아서 나눠서 확인하고 있어요. {count(result.checkedThrough ?? 0)}번째 기록까지 {count(checked)}건을 확인했고, 지금까지 어긋난 곳은 없어요.
                {result.totalEntries ? ` 전체는 ${count(result.totalEntries)}건이에요.` : ''}
              </span>
              <Button variant="outline" size="sm" disabled={check.isPending} onClick={() => check.mutate(result.nextAfter as number)}>
                {check.isPending ? <Spinner data-icon="inline-start" /> : null}
                이어서 확인하기
              </Button>
            </AlertDescription>
          </Alert>
        ) : (
          <Alert variant="destructive">
            <ShieldAlertIcon />
            <AlertTitle>기록이 바뀐 흔적이 있어요</AlertTitle>
            <AlertDescription>
              {count(checked)}건을 확인하다 어긋난 곳을 찾았어요. 데이터베이스에 직접 접근한 기록이 있는지 확인하고, 백업과 비교하세요.
              {result.firstProblem ? ` 처음 어긋난 곳: ${typeof result.firstProblem === 'string' ? result.firstProblem : JSON.stringify(result.firstProblem)}` : ''}
            </AlertDescription>
          </Alert>
        )
      ) : null}
    </div>
  )
}

/** Everything recorded about sign-ins, changes and approvals, newest first. */
export function AuditPage() {
  const chain = useChainCheck()
  const [checking, setChecking] = useState(false)
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="감사 로그"
        description="누가 언제 무엇을 했는지의 기록이에요. 줄을 누르면 기록된 내용을 모두 볼 수 있어요."
        actions={
          <Button variant="ghost" size="sm" onClick={() => setChecking(true)}>
            {chain.check.isPending ? <Spinner data-icon="inline-start" /> : <ShieldCheckIcon data-icon="inline-start" />}
            위변조 확인
          </Button>
        }
      />
      <AuditView keyPrefix="admin-audit" inAddress />
      <Dialog open={checking} onOpenChange={setChecking}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>기록이 바뀌지 않았는지 확인</DialogTitle>
            <DialogDescription>
              기록마다 내용의 지문을 남기고, 하루 한 번 그때까지의 기록을 서버만 아는 키로 서명해 묶어 두어요. 서명된 기록을 고치거나 지우면 여기서 드러나요. 마지막 서명 뒤에 쌓인 기록은 다음 서명 전까지 지문으로만 확인해요.
            </DialogDescription>
          </DialogHeader>
          <ChainCheck {...chain} />
        </DialogContent>
      </Dialog>
    </div>
  )
}
