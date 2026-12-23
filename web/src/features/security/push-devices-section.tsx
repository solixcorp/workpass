import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, SmartphoneIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { browserLabel } from '@/lib/push-challenge'
import { enrollThisBrowser, pushDevicesQuery, revokeDevice, type PushDevice } from '@/lib/push-device'
import { useReverification } from './reverify'

function enrollError(cause: unknown): string {
  if (cause instanceof ApiError && cause.status === 409) return '승인 기기는 10대까지 등록할 수 있어요. 쓰지 않는 기기를 먼저 해제하세요.'
  if (cause instanceof ApiError && cause.status === 403) return '본인 확인이 끝나지 않았거나 시간이 지났어요. 창을 닫고 다시 시도하세요.'
  if (cause instanceof ApiError) return '이 브라우저를 등록하지 못했어요. 잠시 후 다시 시도하세요.'
  return '이 브라우저에 승인 키를 저장하지 못했어요. 시크릿 창이라면 일반 창에서 등록하세요.'
}

/** The browsers that may answer a sign-in on another device. Their requests show at the top of the page (push-requests.tsx). */
export function PushDevicesSection() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useQuery(pushDevicesQuery)
  const [adding, setAdding] = useState(false)
  const [target, setTarget] = useState<PushDevice | null>(null)
  const reverify = useReverification()

  const revoke = useMutation({
    mutationFn: (id: string) => revokeDevice(id),
    onSuccess: () => toast.success('승인 기기를 해제했어요.'),
    onError: (cause: unknown) =>
      toast.error(cause instanceof ApiError && cause.status === 403 ? '추가 인증을 마친 뒤 해제할 수 있어요.' : '승인 기기를 해제하지 못했어요.'),
    onSettled: () => {
      setTarget(null)
      return queryClient.invalidateQueries({ queryKey: ['push'] })
    },
  })

  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">승인 기기</h2>
          <p className="text-[13px] text-ink-2 break-keep">다른 곳에서 로그인할 때 여기 등록한 기기에서 숫자를 눌러 확인해요.</p>
        </div>
        {data && !data.here ? (
          <Button variant="outline" size="sm" onClick={() => void reverify.ask(() => setAdding(true))}>
            <PlusIcon data-icon="inline-start" />이 브라우저 등록
          </Button>
        ) : null}
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>승인 기기를 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-16 rounded-lg" />
      ) : data.devices.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>등록한 승인 기기가 없어요</EmptyTitle>
            <EmptyDescription>늘 로그인해 두는 휴대폰이나 컴퓨터의 브라우저를 등록하세요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <ItemGroup className="gap-2">
          {data.devices.map((device) => (
            <Item key={device.id} variant="outline">
              <ItemMedia variant="icon">
                <SmartphoneIcon />
              </ItemMedia>
              <ItemContent>
                <ItemTitle>
                  {device.label}
                  {device.id === data.here?.id ? <Badge variant="secondary">이 브라우저</Badge> : null}
                </ItemTitle>
                <ItemDescription>
                  {formatDateTime(device.createdAt)} 등록
                  {device.lastUsedAt ? ` · 마지막 승인 ${formatDateTime(device.lastUsedAt)}` : ' · 아직 승인한 적 없음'}
                </ItemDescription>
              </ItemContent>
              <ItemActions>
                <Button variant="destructive-ghost" size="icon-sm" aria-label={`${device.label} 해제`} disabled={revoke.isPending} onClick={() => setTarget(device)}>
                  <Trash2Icon />
                </Button>
              </ItemActions>
            </Item>
          ))}
        </ItemGroup>
      )}
      {reverify.dialog}
      {adding ? <EnrollDialog onClose={() => setAdding(false)} /> : null}
      <ConfirmDialog
        open={target !== null}
        title="이 승인 기기를 해제할까요?"
        description="해제하면 이 기기에서는 더 이상 로그인을 승인할 수 없어요. 그 기기에서 로그아웃되지는 않아요."
        details={target ? [{ label: '이름', value: target.label }, { label: '등록일', value: formatDateTime(target.createdAt) }] : []}
        confirmLabel="해제"
        pending={revoke.isPending}
        onConfirm={() => target && revoke.mutate(target.id)}
        onCancel={() => setTarget(null)}
      />
    </section>
  )
}

function EnrollDialog({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const [label, setLabel] = useState(() => browserLabel(navigator.userAgent))
  const enroll = useMutation({
    mutationFn: () => enrollThisBrowser(label.trim()),
    onSuccess: async () => {
      toast.success('이 브라우저를 승인 기기로 등록했어요.')
      await queryClient.invalidateQueries({ queryKey: ['push'] })
      onClose()
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (label.trim() && !enroll.isPending) enroll.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !enroll.isPending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>승인 기기 등록</DialogTitle>
            <DialogDescription>본인만 쓰는 브라우저에서만 등록하세요. 승인하려면 이 브라우저에 로그인되어 있어야 해요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field data-invalid={enroll.isError ? true : undefined}>
              <FieldLabel htmlFor="push-device-label">기기 이름</FieldLabel>
              <Input id="push-device-label" autoFocus maxLength={64} value={label} onChange={(event) => setLabel(event.target.value)} onFocus={(event) => event.target.select()} />
              <FieldDescription>예: 내 휴대폰, 회사 노트북</FieldDescription>
              {enroll.isError ? <FieldError>{enrollError(enroll.error)}</FieldError> : null}
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={enroll.isPending} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" disabled={enroll.isPending || !label.trim()}>
              {enroll.isPending ? <Spinner data-icon="inline-start" /> : null}
              등록
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
