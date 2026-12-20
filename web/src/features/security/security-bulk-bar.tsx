import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LogOutIcon, ShieldOffIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { authClient } from '@/lib/auth-client'
import { formatDateTime } from '@/lib/format'
import { clearPicks, getPicked, unpick, usePicked, useSelectAll } from '@/lib/selection'
import { RevokeDialog, type RevokeTarget } from './devices-section'
import { devicePick, isActiveDevice, placeOf, sessionPick, sessionsQuery, trustedDevicesQuery, type DeviceSession } from './lists'

/**
 * The bar for both of the security page's lists: sign the picked devices out, take back trust from
 * the picked browsers. Each list is its own pick scope, so picks normally come from one; ⌘A with
 * nothing picked takes both, and then each action says which part it acts on. The device in use is
 * never in a sign-out (its card cannot be picked).
 */
export function SecurityBulkBar() {
  const queryClient = useQueryClient()
  const sessions = useQuery(sessionsQuery)
  const devices = useQuery(trustedDevicesQuery)
  const picks = usePicked()
  const [signingOut, setSigningOut] = useState(false)
  const [untrust, setUntrust] = useState<RevokeTarget | null>(null)

  const others = (sessions.data ?? []).filter((entry) => !entry.current)
  const active = (devices.data?.devices ?? []).filter(isActiveDevice)
  const sessionIds = others.map((entry) => sessionPick(entry.id))
  const deviceIds = active.map((device) => devicePick(device.id))
  const ids = [...sessionIds, ...deviceIds]
  // ⌘A widens the list being picked in; with nothing picked yet, both.
  useSelectAll(() => {
    const now = getPicked()
    const inSessions = sessionIds.some((id) => now.has(id))
    const inDevices = deviceIds.some((id) => now.has(id))
    if (inSessions && !inDevices) return sessionIds
    if (inDevices && !inSessions) return deviceIds
    return ids
  })
  usePrunePicks(sessions.isPending || devices.isPending ? undefined : ids)

  const pickedSessions = others.filter((entry) => picks.has(sessionPick(entry.id)))
  const pickedDevices = active.filter((device) => picks.has(devicePick(device.id)))
  const count = pickedSessions.length + pickedDevices.length

  const signOut = useMutation({
    mutationFn: (targets: DeviceSession[]) =>
      runBulk(
        targets,
        async (entry) => {
          const result = await authClient.revokeSession({ token: entry.token })
          if (result.error) throw new Error(result.error.message ?? 'Failed to revoke')
        },
        {
          done: (n) => `기기 ${n}개의 로그인을 종료했어요.`,
          partial: (done, failed) => `기기 ${done}개는 로그인을 종료했지만 ${failed}개는 종료하지 못했어요.`,
          failed: '세션을 종료하지 못했어요.',
        },
      ),
    onSuccess: (run) => {
      unpick(run.done.map((entry) => sessionPick(entry.id)))
      setSigningOut(false)
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: sessionsQuery.queryKey }),
  })

  // Every trusted device picked: the one "모두 해제" call. Otherwise one per device, the password checked once.
  function startUntrust() {
    const all = pickedDevices.length > 1 && pickedDevices.length === active.length
    setUntrust({
      ids: all ? null : pickedDevices.map((device) => device.id),
      label: `기기 ${pickedDevices.length}개`,
      names: pickedDevices.map((device) => device.label || '이름 없는 기기'),
    })
  }

  return (
    <>
      <SelectionDock count={count}>
        <SelectionBar count={count} label="고른 기기" onClear={clearPicks}>
          {pickedSessions.length ? (
            <BarButton
              icon={LogOutIcon}
              label="로그아웃"
              name="고른 기기에서 로그아웃"
              note={pickedDevices.length ? `로그인된 기기 ${pickedSessions.length}개만` : null}
              hotkey={DELETE_KEY}
              danger
              disabled={signOut.isPending}
              onClick={() => setSigningOut(true)}
            />
          ) : null}
          {pickedDevices.length ? (
            <BarButton
              icon={ShieldOffIcon}
              label="신뢰 해제"
              name="고른 기기 신뢰 해제"
              note={pickedSessions.length ? `신뢰한 기기 ${pickedDevices.length}개만` : null}
              hotkey={pickedSessions.length ? undefined : DELETE_KEY}
              danger
              onClick={startUntrust}
            />
          ) : null}
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={signingOut}
        title={`기기 ${pickedSessions.length}개의 로그인을 종료할까요?`}
        description="고른 기기는 바로 로그아웃되고 다시 로그인해야 해요. 지금 쓰고 있는 이 기기는 고를 수 없어서 그대로예요. 그 기기들에서 앱에 이미 연결해 둔 로그인 상태는 남을 수 있으니, 의심스러우면 ‘내 정보’에서 모든 세션을 종료하거나 앱 연결을 해제하세요."
        details={[{ label: '기기', value: <SessionList sessions={pickedSessions} /> }]}
        confirmLabel="종료"
        pending={signOut.isPending}
        onConfirm={() => signOut.mutate(pickedSessions)}
        onCancel={() => setSigningOut(false)}
      />
      <RevokeDialog
        target={untrust}
        onClose={() => setUntrust(null)}
        onRevoked={(done) => unpick((done ?? active.map((device) => device.id)).map(devicePick))}
      />
    </>
  )
}

function SessionList({ sessions }: { sessions: readonly DeviceSession[] }) {
  const shown = sessions.slice(0, 5)
  return (
    <span className="flex flex-col gap-0.5">
      {shown.map((entry) => (
        <span key={entry.id} className="truncate">
          {entry.label}{' '}
          <span className="text-ink-3">
            {placeOf(entry.location) || entry.ipAddress || '위치 알 수 없음'} · {formatDateTime(entry.updatedAt ?? entry.createdAt)}
          </span>
        </span>
      ))}
      {sessions.length > shown.length ? <span className="text-ink-3">외 {sessions.length - shown.length}개</span> : null}
    </span>
  )
}
