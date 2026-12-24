import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LogOutIcon, ShieldOffIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { formatDateTime } from '@/lib/format'
import { clearPicks, getPicked, unpick, usePicked, useSelectAll, visibleRowIds } from '@/lib/selection'
import { RevokeDialog, type RevokeTarget } from './devices-section'
import { devicePick, endIfThere, isActiveDevice, sessionPick, sessionsQuery, trustedDevicesQuery, type DeviceSession } from './lists'
import { activeAt, groupSessions, type SessionGroup } from './sessions'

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

  const others = groupSessions(sessions.data ?? []).filter((group) => !group.current)
  const active = (devices.data?.devices ?? []).filter(isActiveDevice)
  const sessionIds = others.map((group) => sessionPick(group.key))
  const deviceIds = active.map((device) => devicePick(device.id))
  const ids = [...sessionIds, ...deviceIds]
  // ⌘A widens the list being picked in; with nothing picked yet, both.
  useSelectAll(() => {
    // Only what is on screen: rows under "더 보기" are not picked unseen.
    const seen = new Set(visibleRowIds())
    const now = getPicked()
    const inSessions = sessionIds.some((id) => now.has(id))
    const inDevices = deviceIds.some((id) => now.has(id))
    if (inSessions && !inDevices) return sessionIds.filter((id) => seen.has(id))
    if (inDevices && !inSessions) return deviceIds.filter((id) => seen.has(id))
    return ids.filter((id) => seen.has(id))
  })
  usePrunePicks(sessions.isPending || devices.isPending ? undefined : ids)

  const pickedGroups = others.filter((group) => picks.has(sessionPick(group.key)))
  const pickedSessions = pickedGroups.flatMap((group) => group.sessions)
  const pickedDevices = active.filter((device) => picks.has(devicePick(device.id)))
  const count = pickedGroups.length + pickedDevices.length

  const signOut = useMutation({
    mutationFn: (targets: DeviceSession[]) =>
      runBulk(targets, endIfThere, {
        done: (n) => `로그인 ${n}개를 종료했어요.`,
        partial: (done, failed) => `로그인 ${done}개는 종료했지만 ${failed}개는 종료하지 못했어요.`,
        failed: '로그인을 종료하지 못했어요.',
      }),
    onSuccess: (run) => {
      // A place whose sign-ins all ended lets its pick go; one with a failure keeps it.
      if (!run.failed.length) unpick(pickedGroups.map((group) => sessionPick(group.key)))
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
              note={pickedDevices.length ? `로그인된 기기 ${pickedGroups.length}개만` : null}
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
              note={pickedGroups.length ? `신뢰한 기기 ${pickedDevices.length}개만` : null}
              hotkey={pickedSessions.length ? undefined : DELETE_KEY}
              danger
              onClick={startUntrust}
            />
          ) : null}
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={signingOut}
        title={`로그인 ${pickedSessions.length}개를 종료할까요?`}
        description="바로 로그아웃되고 다시 로그인해야 해요. 지금 쓰는 이 기기는 고를 수 없어서 그대로예요. 앱에 이미 연결해 둔 로그인은 남을 수 있으니, 의심스러우면 ‘내 정보’에서 모든 세션을 종료하거나 앱 연결을 해제하세요."
        details={[{ label: '기기', value: <GroupList groups={pickedGroups} /> }]}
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

function GroupList({ groups }: { groups: readonly SessionGroup[] }) {
  const shown = groups.slice(0, 5)
  return (
    <span className="flex flex-col gap-0.5">
      {shown.map((group) => (
        <span key={group.key} className="truncate">
          {group.name}{' '}
          <span className="text-ink-3">
            {group.place || '위치 알 수 없음'} · {group.sessions.length > 1 ? `로그인 ${group.sessions.length}개` : formatDateTime(activeAt(group.sessions[0]!))}
          </span>
        </span>
      ))}
      {groups.length > shown.length ? <span className="text-ink-3">외 {groups.length - shown.length}개</span> : null}
    </span>
  )
}
