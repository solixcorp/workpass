import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LogOutIcon, ShieldOffIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { formatWhen } from '@/lib/format'
import { clearPicks, unpick, usePicked, useSelectAll, visibleRowIds } from '@/lib/selection'
import { devicePick, endIfThere, isActiveDevice, sessionPick, sessionsQuery, trustedDevicesQuery, type DeviceSession } from './lists'
import { activeAt, APPS_STAY, deviceName, groupSessions, type SessionGroup } from './sessions'
import { RevokeDialog, type RevokeTarget } from './revoke-trust-dialog'

/** Picks belong to the page they were made on. These pages share one address, so moving on does not drop them by itself. */
function usePagePicks(ids: string[] | undefined) {
  useEffect(() => clearPicks, [])
  // Only what is on screen: rows under "더 보기" are not picked unseen.
  useSelectAll(() => {
    const seen = new Set(visibleRowIds())
    return (ids ?? []).filter((id) => seen.has(id))
  })
  usePrunePicks(ids)
}

/** The bar of 내 기기: signs the picked devices out. The device in use is never among them (its row cannot be picked). */
export function SecurityBulkBar() {
  const queryClient = useQueryClient()
  const { data } = useQuery(sessionsQuery)
  const picks = usePicked()
  const [asking, setAsking] = useState(false)

  const others = data && groupSessions(data).filter((group) => !group.current)
  usePagePicks(others?.map((group) => sessionPick(group.key)))
  const picked = (others ?? []).filter((group) => picks.has(sessionPick(group.key)))
  const sessions = picked.flatMap((group) => group.sessions)

  const signOut = useMutation({
    mutationFn: (targets: DeviceSession[]) =>
      runBulk(targets, endIfThere, {
        done: (n) => `로그인 ${n}개를 종료했어요.`,
        partial: (done, failed) => `로그인 ${done}개는 종료했지만 ${failed}개는 종료하지 못했어요.`,
        failed: '로그인을 종료하지 못했어요.',
      }),
    onSuccess: (run) => {
      // A device whose sign-ins all ended lets its pick go; one with a failure keeps it.
      if (!run.failed.length) unpick(picked.map((group) => sessionPick(group.key)))
      setAsking(false)
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: sessionsQuery.queryKey }),
  })

  return (
    <>
      <SelectionDock count={picked.length}>
        <SelectionBar count={picked.length} unit="대" label="고른 기기" onClear={clearPicks}>
          <BarButton icon={LogOutIcon} label="로그아웃" name="고른 기기에서 로그아웃" hotkey={DELETE_KEY} danger disabled={signOut.isPending} onClick={() => setAsking(true)} />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={asking}
        title={`기기 ${picked.length}대에서 로그아웃할까요?`}
        description={`바로 로그아웃되고 다시 로그인해야 해요. ${APPS_STAY}`}
        details={[
          {
            label: '기기',
            value: <PickedList groups={picked} />,
          },
        ]}
        confirmLabel="로그아웃"
        pending={signOut.isPending}
        onConfirm={() => signOut.mutate(sessions)}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}

/** The first few by name, with where and when, so a wrong pick is noticed. */
function PickedList({ groups }: { groups: readonly SessionGroup[] }) {
  return (
    <span className="flex flex-col gap-1.5">
      {groups.slice(0, 5).map((group) => (
        <span key={group.key} className="flex flex-col">
          {group.name}
          <span className="break-keep wrap-anywhere text-ink-3">
            {group.place || '위치 알 수 없음'} · {group.sessions.length > 1 ? `로그인 ${group.sessions.length}개` : formatWhen(activeAt(group.sessions[0]!))}
          </span>
        </span>
      ))}
      {groups.length > 5 ? <span className="text-ink-3">외 {groups.length - 5}대</span> : null}
    </span>
  )
}

/** The bar of 신뢰한 기기: takes back trust from the picked browsers. */
export function TrustedBulkBar() {
  const { data } = useQuery(trustedDevicesQuery)
  const picks = usePicked()
  const [target, setTarget] = useState<RevokeTarget | null>(null)

  const active = data?.devices.filter(isActiveDevice)
  usePagePicks(active?.map((device) => devicePick(device.id)))
  const picked = (active ?? []).filter((device) => picks.has(devicePick(device.id)))

  // Every device picked: the one "모두 해제" call. Otherwise one per device, the password checked once.
  function start() {
    const all = picked.length > 1 && picked.length === active?.length
    setTarget({
      ids: all ? null : picked.map((device) => device.id),
      label: `기기 ${picked.length}대`,
      names: picked.map((device) => deviceName(device.label || '이름 없는 기기')),
    })
  }

  return (
    <>
      <SelectionDock count={picked.length}>
        <SelectionBar count={picked.length} unit="대" label="고른 기기" onClear={clearPicks}>
          <BarButton icon={ShieldOffIcon} label="신뢰 해제" name="고른 기기 신뢰 해제" hotkey={DELETE_KEY} danger onClick={start} />
        </SelectionBar>
      </SelectionDock>
      <RevokeDialog target={target} onClose={() => setTarget(null)} onRevoked={(done) => unpick((done ?? active?.map((device) => device.id) ?? []).map(devicePick))} />
    </>
  )
}
