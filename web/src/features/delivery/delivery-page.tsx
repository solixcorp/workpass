import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { RotateCcwIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { SettingCard, SettingRow } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { RowMenu } from '@/features/admin/list-parts'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { koreanText } from '@/lib/governance'
import { ChannelForm } from './channel-form'
import { CHANNELS, channelState, codeState, type DeliveryView, type Kind, type KindView } from './rules'
import { TestForm } from './test-form'

const deliveryKey = ['admin', 'delivery'] as const

/** How e-mail and text messages leave the system: for each, where it sends and whether it can. */
export function DeliveryPage() {
  const query = useQuery({ queryKey: deliveryKey, queryFn: () => apiFetch<DeliveryView>('/api/admin/delivery') })
  // The channel whose form is open is in the address, so other pages can lead straight to it.
  const { setup = null } = useSearch({ strict: false }) as { setup?: Kind | null }
  const navigate = useNavigate()
  const open = (kind: Kind | null) => void navigate({ to: '/admin/delivery', search: kind ? { setup: kind } : {}, replace: kind === null })
  const [testing, setTesting] = useState<Kind | null>(null)
  const [resetting, setResetting] = useState<Kind | null>(null)
  const view = query.data
  const codes = view ? codeState(view.smsOtp, view.sms) : null

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="메시지 발송" description="비밀번호 설정 링크, 인증 코드, 알림을 보낼 서비스를 정해요." />
      {view ? (
        <div className="flex flex-col gap-4">
          {view.canStoreSecrets ? null : (
            <Alert variant="warning">
              <AlertDescription>
                <span>
                  서버에 암호화 키가 없어서 API 키나 비밀번호를 저장할 수 없어요. 서버 설정에 <code className="font-mono text-[13px]">AEAD_SEALING_KEY</code>를 넣은 뒤 다시 열어 주세요.
                </span>
              </AlertDescription>
            </Alert>
          )}
          <SettingCard>
            {(['email', 'sms'] as const).map((kind) => (
              <Channel key={kind} kind={kind} view={view[kind]} otherCodes={codes !== null} onSetUp={() => open(kind)} onTest={() => setTesting(kind)} onReset={() => setResetting(kind)} />
            ))}
            {codes ? <SettingRow title="문자 인증 코드" mark={codes.trouble ? <Badge variant="destructive">보낼 수 없음</Badge> : <Badge variant="outline">서버 설정</Badge>} description={codes.text} /> : null}
          </SettingCard>
        </div>
      ) : query.isPending ? (
        <Skeleton className="h-36 rounded-lg" />
      ) : (
        <Alert variant="destructive">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            발송 설정을 불러오지 못했어요.
            <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
              다시 불러오기
            </Button>
          </AlertDescription>
        </Alert>
      )}
      {view ? (
        <>
          <SetUpDialog kind={setup} view={view} onClose={() => open(null)} onTest={setTesting} />
          <Dialog open={testing !== null} onOpenChange={(next) => !next && setTesting(null)}>
            <DialogContent className="sm:max-w-md">{testing ? <TestForm kind={testing} onClose={() => setTesting(null)} /> : null}</DialogContent>
          </Dialog>
          <ResetDialog kind={resetting} onClose={() => setResetting(null)} />
        </>
      ) : null}
    </div>
  )
}

function Channel({ kind, view, otherCodes, onSetUp, onTest, onReset }: { kind: Kind; view: KindView; otherCodes: boolean; onSetUp: () => void; onTest: () => void; onReset: () => void }) {
  const { title } = CHANNELS[kind]
  const state = channelState(kind, view)
  const { trouble } = state
  // Codes have a line of their own then; this channel only sends notices.
  const text = kind === 'sms' && otherCodes && trouble === 'unset' ? '보안 알림을 문자로 보낼 수 없어요.' : state.text
  return (
    <SettingRow
      title={title}
      mark={
        trouble ? (
          <Badge variant={trouble === 'broken' ? 'destructive' : 'warning'}>보낼 수 없음</Badge>
        ) : view.source === 'deployment' ? (
          <Badge variant="outline" title="서버 설정에 적힌 값이에요. 여기서 저장하면 저장한 값을 써요.">
            서버 설정
          </Badge>
        ) : null
      }
      description={
        <span className="wrap-anywhere" title={view.updatedAt ? `${formatDateTime(view.updatedAt)}에 저장` : undefined}>
          {text}
        </span>
      }
      stacked
    >
      <div className="flex w-full items-center gap-1.5 sm:justify-end">
        {view.available ? (
          <Button variant="ghost" size="sm" className="max-sm:order-1 max-sm:min-h-10" aria-label={`${title} 테스트 보내기`} onClick={onTest}>
            테스트 보내기
          </Button>
        ) : null}
        <Button variant={trouble ? 'default' : 'outline'} size="sm" className="max-sm:min-h-10" aria-label={`${title} ${trouble === 'unset' ? '설정' : '변경'}`} onClick={onSetUp}>
          {trouble === 'unset' ? '설정' : '변경'}
        </Button>
        {view.source === 'console' ? (
          <span className="max-sm:order-2">
            <RowMenu label={title}>
              <DropdownMenuItem variant="destructive" onSelect={onReset}>
                <RotateCcwIcon />
                서버 설정으로 되돌리기
              </DropdownMenuItem>
            </RowMenu>
          </span>
        ) : null}
      </div>
    </SettingRow>
  )
}

function SetUpDialog({ kind, view, onClose, onTest }: { kind: Kind | null; view: DeliveryView; onClose: () => void; onTest: (kind: Kind) => void }) {
  const queryClient = useQueryClient()
  // A click beside the form must not lose what was typed into it.
  const [touched, setTouched] = useState(false)
  function close() {
    setTouched(false)
    onClose()
  }
  return (
    <Dialog open={kind !== null} onOpenChange={(next) => !next && close()}>
      <DialogContent className="sm:max-w-lg" onInteractOutside={(event) => touched && event.preventDefault()}>
        {kind ? (
          <ChannelForm
            kind={kind}
            view={view}
            onTouched={() => setTouched(true)}
            onClose={close}
            onSaved={async () => {
              await queryClient.invalidateQueries({ queryKey: deliveryKey })
              close()
              const now = queryClient.getQueryData<DeliveryView>(deliveryKey)
              toast.success('저장했어요.', now?.[kind].available ? { action: { label: '테스트 보내기', onClick: () => onTest(kind) } } : undefined)
            }}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

function ResetDialog({ kind, onClose }: { kind: Kind | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const reset = useMutation({
    mutationFn: (channel: Kind) => apiFetch(`/api/admin/delivery/${channel}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('서버 설정으로 되돌렸어요.'),
    onError: (cause) => toast.error(koreanText(cause, '되돌리지 못했어요. 잠시 후 다시 시도하세요.')),
    onSettled: async () => {
      await queryClient.invalidateQueries({ queryKey: deliveryKey })
      onClose()
    },
  })
  return (
    <ConfirmDialog
      open={kind !== null}
      title="서버 설정으로 되돌릴까요?"
      description={`여기서 저장한 서비스와 키를 지워요. ${kind ? CHANNELS[kind].stop : ''}`}
      confirmLabel="되돌리기"
      pending={reset.isPending}
      onConfirm={() => kind && reset.mutate(kind)}
      onCancel={onClose}
    />
  )
}
