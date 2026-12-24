import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ChoiceList, SettingCard, SettingRow, SettingSection, TypedField } from '@/components/setting-row'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FieldError } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { namesOf } from '@/features/admin/governance-data'
import { MoreSettings } from '@/features/admin/integration/parts'
import { GroupChecklist } from '@/features/admin/people'
import { undoAction } from '@/lib/admin-settings'
import { koreanText } from '@/lib/governance'
import { DEFAULTS, narrowsSignal } from './rules'
import type { LocationView, Policy } from './types'
import { useSavePolicy } from './use-location'

const NOT_SAVED = '저장하지 못했어요. 잠시 후 다시 시도하세요.'

const SIGNALS: Array<{ value: Policy['signal']; label: string; description: string; narrower: string }> = [
  { value: 'network_or_browser', label: '둘 다', description: '인터넷 연결의 위치를 먼저 보고, 장소 밖이면 브라우저에 위치를 물어봐요.', narrower: '' },
  {
    value: 'network',
    label: '인터넷 연결의 위치',
    description: 'IP로 알아낸 도시 단위 위치예요. VPN을 쓰면 VPN이 있는 곳으로 보여요.',
    narrower: '연결이 다른 도시로 보이는 사람은 장소 안에 있어도 로그인할 수 없어요. 브라우저의 위치는 더 이상 묻지 않아요.',
  },
  {
    value: 'browser',
    label: '브라우저의 위치',
    description: '로그인할 때 위치 공유를 요청해요. 정확하지만 기기에서 속일 수 있어요.',
    narrower: '브라우저에서 위치를 공유하지 않는 사람은 회사 네트워크가 아니면 로그인할 수 없어요.',
  },
]

/** How a sign-in is checked against the places. Only there while something is checked. */
export function CheckSection({ view }: { view: LocationView }) {
  const { policy } = view
  const save = useSavePolicy()
  const [asking, setAsking] = useState<(typeof SIGNALS)[number] | null>(null)
  const [open, setOpen] = useState(false)

  function change(signal: Policy['signal'], undo = true) {
    const before = policy.signal
    save.mutate(
      { signal },
      {
        onSuccess: () => toast.success(undo ? '위치를 알아내는 방법을 바꿨어요.' : '되돌렸어요.', { id: 'location-signal', action: undo ? undoAction(() => change(before, false)) : undefined }),
        onError: (cause) => !undo && toast.error(koreanText(cause, '되돌리지 못했어요.'), { id: 'location-signal' }),
      },
    )
  }

  return (
    <SettingSection title="위치를 알아내는 방법" description="회사 네트워크로 등록한 IP에서는 위치를 확인하지 않아요.">
      <ChoiceList
        id="location-signal"
        label="위치를 알아내는 방법"
        value={save.isPending ? (save.variables.signal ?? policy.signal) : policy.signal}
        saving={save.isPending}
        choices={SIGNALS}
        onChange={(signal) => {
          if (!narrowsSignal(policy, signal)) return change(signal)
          setAsking(SIGNALS.find((entry) => entry.value === signal) ?? null)
          setOpen(true)
        }}
      />
      {save.error && !save.isPending ? <FieldError>{koreanText(save.error, NOT_SAVED)}</FieldError> : null}
      <SettingCard>
        <ExemptGroups view={view} />
      </SettingCard>
      <MoreSettings title="고급 설정" fields={[]}>
        {policy.signal === 'browser' ? null : (
          <NumberSetting policy={policy} name="networkMarginKm" unit="km" min={0} max={500} title="연결 위치의 여유" description="IP로 알아낸 위치는 거칠어서, 장소에서 이만큼 벗어나도 통과시켜요." />
        )}
        {policy.signal === 'network' ? null : (
          <>
            <NumberSetting policy={policy} name="maxAccuracyM" unit="m" min={20} max={50_000} title="브라우저 위치의 최대 오차" description="오차가 이보다 크면 받지 않아요." />
            <NumberSetting policy={policy} name="corroborationKm" unit="km" min={1} max={500} title="두 위치의 최대 거리" description="브라우저가 말한 장소와 IP의 위치가 이보다 멀면 속인 것으로 봐요." />
          </>
        )}
      </MoreSettings>
      <ConfirmDialog
        open={open}
        title={`${asking?.label ?? ''}만 쓸까요?`}
        description={asking?.narrower}
        confirmLabel="바꾸기"
        pending={false}
        onConfirm={() => {
          setOpen(false)
          if (asking) change(asking.value)
        }}
        onCancel={() => setOpen(false)}
      />
    </SettingSection>
  )
}

function NumberSetting({
  policy,
  name,
  unit,
  min,
  max,
  title,
  description,
}: {
  policy: Policy
  name: keyof typeof DEFAULTS
  unit: string
  min: number
  max: number
  title: string
  description: string
}) {
  const save = useSavePolicy()
  const [problem, setProblem] = useState<string | null>(null)
  const id = `location-${name}`
  const value = policy[name] ?? DEFAULTS[name]
  const error = problem ?? (save.error && !save.isPending ? koreanText(save.error, NOT_SAVED) : null)

  function submit(typed: string) {
    const next = Number(typed)
    if (typed === '' || !Number.isInteger(next) || next < min || next > max) return setProblem(`${min.toLocaleString('ko-KR')}에서 ${max.toLocaleString('ko-KR')} 사이로 입력해 주세요.`)
    save.mutate({ [name]: next }, { onSuccess: () => toast.success(`${title}: ${next.toLocaleString('ko-KR')}${unit}`) })
  }

  return (
    <div className="sm:[--field-width:12rem]">
      <SettingRow
        id={id}
        title={title}
        description={description}
        note={
          value === DEFAULTS[name] || save.isPending ? null : (
            <Button variant="link" size="xs" className="h-auto px-0 text-[13px] text-ink-2 underline! underline-offset-4" onClick={() => submit(String(DEFAULTS[name]))}>
              기본값({DEFAULTS[name].toLocaleString('ko-KR')}
              {unit})으로
            </Button>
          )
        }
        error={error}
        stacked
      >
        <TypedField
          key={value}
          id={id}
          value={String(value)}
          suffix={unit}
          described
          inputMode="numeric"
          saving={save.isPending}
          error={error}
          onSave={submit}
          onDraft={() => {
            setProblem(null)
            if (save.error) save.reset()
          }}
        />
      </SettingRow>
    </div>
  )
}

function ExemptGroups({ view }: { view: LocationView }) {
  const [open, setOpen] = useState(false)
  const names = view.policy.exemptGroups.map((id) => view.groups.find((group) => group.id === id)?.name ?? '삭제된 그룹')
  return (
    <>
      <SettingRow title="예외 그룹" description={names.length ? `${namesOf(names)}에 있는 사람은 어디서나 로그인해요.` : '어디서나 로그인할 수 있는 그룹이에요. 아직 없어요.'}>
        <Button variant="outline" size="sm" className="max-sm:min-h-10" aria-label={`예외 그룹 ${names.length ? '바꾸기' : '고르기'}`} onClick={() => setOpen(true)}>
          {names.length ? '바꾸기' : '고르기'}
        </Button>
      </SettingRow>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">{open ? <ExemptForm view={view} onClose={() => setOpen(false)} /> : null}</DialogContent>
      </Dialog>
    </>
  )
}

function ExemptForm({ view, onClose }: { view: LocationView; onClose: () => void }) {
  const save = useSavePolicy()
  const { policy } = view
  // The server refuses a group that was deleted since, and there is no checkbox to clear it with.
  const [groups, setGroups] = useState(() => policy.exemptGroups.filter((id) => view.groups.some((group) => group.id === id)))
  const removed = policy.exemptGroups.some((id) => !groups.includes(id))
  return (
    <>
      <DialogHeader>
        <DialogTitle>예외 그룹</DialogTitle>
        <DialogDescription>출장이나 재택이 많은 사람, 그리고 막히면 안 되는 관리자의 그룹을 골라 주세요.</DialogDescription>
      </DialogHeader>
      <GroupChecklist legend="그룹" value={groups} onChange={setGroups} />
      {removed && policy.mode === 'enforce' ? <p className="text-[13px] text-warn-text">뺀 그룹의 사람은 장소 밖에서 로그인할 수 없게 돼요.</p> : null}
      {save.error ? <FieldError>{koreanText(save.error, NOT_SAVED)}</FieldError> : null}
      <DialogFooter>
        <Button variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button
          disabled={save.isPending}
          onClick={() =>
            save.mutate(
              { exemptGroups: groups },
              {
                onSuccess: () => {
                  toast.success('예외 그룹을 저장했어요.')
                  onClose()
                },
              },
            )
          }
        >
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
    </>
  )
}
