import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { ApiError } from '@/lib/api'
import { formatDateTime, formatDay } from '@/lib/format'
import { pushDevicesQuery, revokeDevice, type PushDevice } from '@/lib/push-device'
import { EnrollDialog } from './push-enroll-dialog'
import { useReverification } from './reverify'
import { RowMenu, SubRow } from './row'

/** The browsers that may answer a sign-in on another device. Their requests show at the top of the page (push-requests.tsx). */
export function usePushDevices() {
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

  const devices = data?.devices ?? []
  const list = devices.length ? (
    <ul className="flex flex-col pb-1.5">
      {devices.map((device) => (
        <SubRow
          key={device.id}
          title={
            <>
              {device.label}
              {device.id === data?.here?.id ? <span className="text-ink-3"> · 이 브라우저</span> : null}
            </>
          }
          hint={
            <span title={`${formatDateTime(device.createdAt)} 등록${device.lastUsedAt ? `, 마지막 승인 ${formatDateTime(device.lastUsedAt)}` : ''}`}>
              {device.lastUsedAt ? `마지막 승인 ${formatDay(device.lastUsedAt)}` : `${formatDay(device.createdAt)} 등록`}
            </span>
          }
          actions={
            <RowMenu label={device.label} disabled={revoke.isPending}>
              <DropdownMenuItem variant="destructive" onSelect={() => setTarget(device)}>
                해제
              </DropdownMenuItem>
            </RowMenu>
          }
        />
      ))}
    </ul>
  ) : null

  const dialogs = (
    <>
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
    </>
  )

  return {
    count: isPending || error ? null : devices.length,
    failed: Boolean(error),
    /** This browser is not registered yet. */
    canRegister: Boolean(data) && !data!.here,
    register: () => void reverify.ask(() => setAdding(true)),
    list,
    dialogs,
  }
}
