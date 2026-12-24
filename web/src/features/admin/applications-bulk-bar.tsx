import { useMutation, useQueryClient } from '@tanstack/react-query'
import { PowerIcon, PowerOffIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { clearPicks, usePicked } from '@/lib/selection'
import { TURN_OFF_FIRST } from './integration/delete-button'
import { TURN_OFF_EFFECT } from './list-logic'

type BulkApplication = { slug: string; name: string; enabled: boolean; protected?: boolean }

const applicationsKey = ['admin', 'applications'] as const

const switchPath = (app: BulkApplication, enabled: boolean) => `/api/admin/applications/${app.slug}/${enabled ? 'enable' : 'disable'}`

/**
 * What can be done to the picked apps at once: turn them on or off, or delete the ones that are off. The built-in
 * WorkPass app (기본 앱) can be picked with the rest but is left out of every action.
 */
export function ApplicationsBulkBar({ applications }: { applications: readonly BulkApplication[] }) {
  const queryClient = useQueryClient()
  const picked = usePicked()
  const [confirming, setConfirming] = useState(false)
  // What the confirmation names, kept as it was asked so the dialog doesn't change while it closes.
  const [doomed, setDoomed] = useState<BulkApplication[]>([])
  const [turningOff, setTurningOff] = useState<BulkApplication[] | null>(null)
  const list = applications.filter((app) => picked.has(app.slug))
  const editable = list.filter((app) => !app.protected)
  const off = editable.filter((app) => !app.enabled)
  const on = editable.filter((app) => app.enabled)
  const builtIn = editable.length < list.length

  const refresh = () => queryClient.invalidateQueries({ queryKey: applicationsKey })
  const bulk = useMutation({
    mutationFn: async (job: () => Promise<unknown>) => job(),
    onSettled: () => void refresh(),
  })

  const turn = (enabled: boolean, targets: BulkApplication[]) => {
    bulk.mutate(() =>
      runBulk(
        targets,
        (app) => apiFetch(switchPath(app, enabled), { method: 'POST' }),
        enabled
          ? { done: (n) => `앱 ${n}개를 켰어요.`, partial: (done, failed) => `${done}개는 켰지만 ${failed}개는 켜지 못했어요.`, failed: '앱을 켜지 못했어요.' }
          : { done: (n) => `앱 ${n}개를 껐어요.`, partial: (done, failed) => `${done}개는 껐지만 ${failed}개는 끄지 못했어요.`, failed: '앱을 끄지 못했어요.' },
        // Apps turned back on are told to their people again, so only turning on offers to undo.
        enabled ? (done) => Promise.all(done.map((app) => apiFetch(switchPath(app, false), { method: 'POST' }))).finally(refresh) : undefined,
      ),
    )
  }

  const confirmed = async () => {
    await bulk.mutateAsync(async () => {
      const result = await runBulk(doomed, (app) => apiFetch(`/api/admin/applications/${app.slug}`, { method: 'DELETE' }), {
        done: (n) => `앱 ${n}개를 삭제했어요.`,
        partial: (done, failed) => `${done}개는 삭제했지만 ${failed}개는 삭제하지 못했어요.`,
        failed: '앱을 삭제하지 못했어요.',
      })
      if (!result.failed.length) clearPicks()
    })
    setConfirming(false)
  }

  const builtInNote = builtIn ? '기본 앱은 빼고 처리해요' : null

  return (
    <>
      <SelectionDock count={list.length}>
        <SelectionBar count={list.length} unit="개" label="고른 앱" onClear={clearPicks}>
          <BarButton
            icon={PowerIcon}
            label="켜기"
            note={off.length ? (off.length < list.length ? `꺼진 ${off.length}개만` : null) : '모두 켜져 있어요'}
            disabled={bulk.isPending || !off.length}
            onClick={() => turn(true, off)}
          />
          <BarButton
            icon={PowerOffIcon}
            label="끄기"
            note={
              on.length
                ? on.length < editable.length
                  ? `켜진 ${on.length}개만${builtIn ? ', 기본 앱은 빼고' : ''}`
                  : builtInNote
                : editable.length
                  ? '모두 꺼져 있어요'
                  : '기본 앱은 끌 수 없어요'
            }
            disabled={bulk.isPending || !on.length}
            onClick={() => setTurningOff(on)}
          />
          <BarButton
            icon={Trash2Icon}
            label="삭제"
            hotkey={DELETE_KEY}
            danger
            note={off.length ? (off.length < list.length ? `꺼진 ${off.length}개만` : null) : editable.length ? TURN_OFF_FIRST : '기본 앱은 삭제할 수 없어요'}
            disabled={bulk.isPending || !off.length}
            onClick={() => {
              setDoomed(off)
              setConfirming(true)
            }}
          />
        </SelectionBar>
      </SelectionDock>
      <ConfirmDialog
        open={turningOff !== null}
        title={`앱 ${turningOff?.length ?? 0}개를 끌까요?`}
        description={TURN_OFF_EFFECT}
        details={[{ label: '대상', value: <TargetList items={(turningOff ?? []).map((app) => ({ key: app.slug, label: app.name }))} /> }]}
        confirmLabel="끄기"
        pending={false}
        onConfirm={() => {
          if (turningOff) turn(false, turningOff)
          setTurningOff(null)
        }}
        onCancel={() => setTurningOff(null)}
      />
      <ConfirmDialog
        open={confirming}
        title={`앱 ${doomed.length}개를 삭제할까요?`}
        description="포털에서 사라지고, 각 앱의 로그인 연동(클라이언트, 서비스 제공자 등)도 함께 지워져요. 되돌릴 수 없어요."
        details={[{ label: '대상', value: <TargetList items={doomed.map((app) => ({ key: app.slug, label: app.name, hint: <span className="font-mono text-xs">{app.slug}</span> }))} /> }]}
        confirmLabel="삭제"
        pending={bulk.isPending}
        onConfirm={() => void confirmed()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}
