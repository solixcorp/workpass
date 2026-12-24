import { useMutation } from '@tanstack/react-query'
import { PowerIcon, PowerOffIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { clearPicks, usePicked } from '@/lib/selection'
import { distance, lastPlaces, placeLoss } from './rules'
import type { LocationView, Place } from './types'
import { savePlace, useRefreshLocation } from './use-location'

const save = (place: Place, enabled: boolean) => savePlace({ ...place, enabled })

/** Says why the server refused as well as that it did: usually the change would keep out whoever makes it. */
async function changePlaces(places: Place[], run: (place: Place) => Promise<unknown>, copy: { done: (n: number) => string; partial: (done: number, failed: number) => string; failed: string }, undo?: (done: Place[]) => Promise<unknown>) {
  let reason = ''
  const told = (text: string) => (reason ? `${text} ${reason}` : text)
  return runBulk(
    places,
    (place) =>
      run(place).catch((cause: unknown) => {
        reason ||= koreanText(cause, '')
        throw cause
      }),
    {
      done: copy.done,
      partial: (done, failed) => told(copy.partial(done, failed)),
      // Read only once everything has been answered.
      get failed() {
        return told(copy.failed)
      },
    },
    undo,
  )
}

/** What can be done to the picked places at once: turn them on or off, or delete them. */
export function PlacesBulkBar({ view }: { view: LocationView }) {
  const refresh = useRefreshLocation()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  // What the confirmation names, kept as it was asked so the dialog doesn't change while it closes.
  const [question, setQuestion] = useState<{ places: Place[]; how: 'off' | 'delete' }>({ places: [], how: 'delete' })
  const list = view.places.filter((place) => picked.has(place.id))
  const off = list.filter((place) => !place.enabled)
  const on = list.filter((place) => place.enabled)

  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const turn = (enabled: boolean) =>
    bulk.mutate(() =>
      changePlaces(
        enabled ? off : on,
        (place) => save(place, enabled),
        enabled
          ? { done: (n) => `장소 ${n}개를 켰어요.`, partial: (done, failed) => `${done}개는 켰지만 ${failed}개는 켜지 못했어요.`, failed: '장소를 켜지 못했어요.' }
          : { done: (n) => `장소 ${n}개를 껐어요.`, partial: (done, failed) => `${done}개는 껐지만 ${failed}개는 끄지 못했어요.`, failed: '장소를 끄지 못했어요.' },
        (done) => Promise.all(done.map((place) => save(place, !enabled))).finally(refresh),
      ),
    )

  function ask(places: Place[], how: 'off' | 'delete') {
    const last = lastPlaces(view, places.map((place) => place.id))
    if (last) return void toast.error(last)
    setQuestion({ places, how })
    setConfirming(true)
  }
  const effects = placeLoss(view, question.places.map((place) => place.id), question.how)

  const confirmed = async () => {
    if (question.how === 'off') {
      setConfirming(false)
      return turn(false)
    }
    await bulk.mutateAsync(async () => {
      const result = await changePlaces(question.places, (place) => apiFetch(`/api/admin/location/places/${place.id}`, { method: 'DELETE' }), {
        done: (n) => `장소 ${n}개를 삭제했어요.`,
        partial: (done, failed) => `${done}개는 삭제했지만 ${failed}개는 삭제하지 못했어요.`,
        failed: '삭제하지 못했어요.',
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
            onClick={() => (placeLoss(view, on.map((place) => place.id), 'off').length ? ask(on, 'off') : turn(false))}
          />
          <BarButton
            icon={Trash2Icon}
            label="삭제"
            hotkey={DELETE_KEY}
            danger
            disabled={bulk.isPending}
            onClick={() => ask(list, 'delete')}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={confirming}
        title={`장소 ${question.places.length}개를 ${question.how === 'delete' ? '삭제할까요' : '끌까요'}?`}
        description={effects.length ? effects.join(' ') : '지금 로그인할 수 있는 사람은 그대로예요.'}
        details={[{ label: '장소', value: <TargetList items={question.places.map((place) => ({ key: place.id, label: place.name, hint: `반경 ${distance(place.radiusM)}` }))} /> }]}
        confirmLabel={question.how === 'delete' ? '삭제' : '끄기'}
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}
