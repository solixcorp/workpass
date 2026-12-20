import { useMutation, useQueryClient } from '@tanstack/react-query'
import { PowerIcon, PowerOffIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { clearPicks, usePicked } from '@/lib/selection'
import type { Place } from './types'

const save = (place: Place, enabled: boolean) =>
  apiFetch(`/api/admin/location/places/${place.id}`, { method: 'PUT', body: JSON.stringify({ ...place, enabled }) })

const radius = (place: Place) => (place.radiusM >= 1000 ? `${(place.radiusM / 1000).toLocaleString('ko-KR')}km` : `${place.radiusM}m`)

/** What can be done to the picked places at once: turn them on or off, or delete them. */
export function PlacesBulkBar({ places }: { places: readonly Place[] }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  // What the confirmation names, kept as it was asked so the dialog doesn't change while it closes.
  const [doomed, setDoomed] = useState<Place[]>([])
  const list = places.filter((place) => picked.has(place.id))
  const off = list.filter((place) => !place.enabled)
  const on = list.filter((place) => place.enabled)

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'location'] })
  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const turn = (enabled: boolean) =>
    bulk.mutate(() =>
      runBulk(
        enabled ? off : on,
        (place) => save(place, enabled),
        enabled
          ? { done: (n) => `장소 ${n}개를 켰어요.`, partial: (done, failed) => `${done}개는 켰지만 ${failed}개는 켜지 못했어요.`, failed: '장소를 켜지 못했어요.' }
          : { done: (n) => `장소 ${n}개를 껐어요.`, partial: (done, failed) => `${done}개는 껐지만 ${failed}개는 끄지 못했어요.`, failed: '장소를 끄지 못했어요.' },
        (done) => Promise.all(done.map((place) => save(place, !enabled))).finally(refresh),
      ),
    )

  const confirmed = async () => {
    await bulk.mutateAsync(async () => {
      const result = await runBulk(doomed, (place) => apiFetch(`/api/admin/location/places/${place.id}`, { method: 'DELETE' }), {
        done: (n) => `장소 ${n}개를 지웠어요.`,
        partial: (done, failed) => `${done}개는 지웠지만 ${failed}개는 지우지 못했어요.`,
        failed: '지우지 못했어요.',
      })
      if (!result.failed.length) clearPicks()
    })
    setConfirming(false)
  }

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="개" label="고른 장소" onClear={clearPicks}>
          <BarButton
            icon={PowerIcon}
            label="켜기"
            note={off.length ? (off.length < list.length ? `꺼진 ${off.length}개만` : null) : '모두 켜져 있어요'}
            disabled={bulk.isPending || !off.length}
            onClick={() => turn(true)}
          />
          <BarButton
            icon={PowerOffIcon}
            label="끄기"
            note={on.length ? (on.length < list.length ? `켜진 ${on.length}개만` : null) : '모두 꺼져 있어요'}
            disabled={bulk.isPending || !on.length}
            onClick={() => turn(false)}
          />
          <BarButton
            icon={Trash2Icon}
            label="삭제"
            hotkey={DELETE_KEY}
            danger
            disabled={bulk.isPending}
            onClick={() => {
              setDoomed(list)
              setConfirming(true)
            }}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={confirming}
        title={`장소 ${doomed.length}개를 지울까요?`}
        description="이 장소들을 근거로 통과한 브라우저 확인도 함께 사라져요. 남은 장소가 없으면 적용 중인 정책은 아무도 제한하지 않아요."
        details={[{ label: '대상', value: <TargetList items={doomed.map((place) => ({ key: place.id, label: place.name, hint: `반경 ${radius(place)}` }))} /> }]}
        confirmLabel="지우기"
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}
