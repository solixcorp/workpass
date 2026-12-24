import { useMutation, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ChoiceList, SettingCard, SettingRow, SettingSection } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { namesOf } from '@/features/admin/governance-data'
import { undoAction } from '@/lib/admin-settings'
import { ApiError } from '@/lib/api'
import { loginConfigQuery } from '@/lib/fingerprint'
import { koreanText } from '@/lib/governance'
import { CLOCK_WRONG, shareLocation, type ShareOutcome } from '@/lib/location'
import { connectionText, inForce, ownConnection, placeNames } from './rules'
import type { LocationView, Policy } from './types'
import { useRefreshLocation, useSavePolicy } from './use-location'

const DONE: Record<Policy['mode'], string> = {
  off: '이제 어디서나 로그인할 수 있어요.',
  observe: '이제 장소 밖에서 로그인하면 기록해요.',
  enforce: '이제 정한 장소에서만 로그인할 수 있어요.',
}

const FAILED: Record<Exclude<ShareOutcome, 'ok'>, string> = {
  outside: '이 브라우저가 허용한 장소 안에 있다는 걸 확인하지 못했어요.',
  inaccurate: '브라우저가 알려 준 위치가 너무 부정확해요.',
  blocked: '브라우저가 위치를 알려 주지 않았어요. 주소창에서 위치 권한을 허용해 주세요.',
  rate_limited: '너무 여러 번 시도했어요. 10분 뒤에 다시 해 주세요.',
  unavailable: '위치를 확인하지 못했어요. 잠시 후 다시 시도하세요.',
  clock: CLOCK_WRONG,
}

/** What is in force now, and the choice of it. */
export function ModeSection({ view }: { view: LocationView }) {
  const { policy } = view
  const save = useSavePolicy()
  const [asking, setAsking] = useState(false)
  const open = view.places.filter((place) => place.enabled)
  const exempt = policy.exemptGroups.map((id) => view.groups.find((group) => group.id === id)?.name ?? '삭제된 그룹')
  const state = inForce(view)
  const own = ownConnection(view.self)
  const connection = connectionText(view.edge)
  const code = save.error instanceof ApiError ? (save.error.body as { code?: string } | null)?.code : undefined

  function turn(mode: Policy['mode'], undo = true) {
    const before = policy.mode
    save.mutate(
      { mode },
      {
        onSuccess: () => toast.success(undo ? DONE[mode] : '되돌렸어요.', { id: 'location-mode', action: undo ? undoAction(() => turn(before, false)) : undefined }),
        onError: (cause) => !undo && toast.error(koreanText(cause, '되돌리지 못했어요.'), { id: 'location-mode' }),
      },
    )
  }

  return (
    <SettingSection title="로그인 제한" description={state ? <span className={state.warn ? 'text-warn-text' : undefined}>{state.text}</span> : undefined}>
      <ChoiceList
        id="location-mode"
        label="로그인 제한"
        value={save.isPending ? (save.variables.mode ?? policy.mode) : policy.mode}
        saving={save.isPending}
        choices={[
          { value: 'off', label: '끔', description: '어디서나 로그인할 수 있어요.' },
          {
            value: 'observe',
            label: '기록만',
            description:
              policy.mode === 'observe' ? (
                <>
                  장소 밖의 로그인을 막지 않고 기록해요.{' '}
                  <Link to="/admin/audit" className="text-ink underline underline-offset-4">
                    감사 로그 보기
                  </Link>
                </>
              ) : (
                '장소 밖의 로그인을 막지 않고 감사 로그에 남겨요. 적용하기 전에 누가 걸리는지 볼 수 있어요.'
              ),
          },
          {
            value: 'enforce',
            label: '적용',
            description: '장소 밖에서는 로그인할 수 없어요.',
            blocked: open.length === 0 && policy.mode !== 'enforce' ? '먼저 아래에서 장소를 추가하거나 켜 주세요.' : null,
          },
        ]}
        onChange={(mode) => (mode === 'enforce' ? setAsking(true) : turn(mode))}
      />
      {save.error && !save.isPending ? (
        <Alert variant="destructive">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            <span className="flex-[1_1_16rem]">
              {code === 'needs_browser'
                ? '적용하지 않았어요. 이 접속이 허용한 장소 안인지 알 수 없어서, 적용하면 나도 로그인하지 못할 수 있어요. 브라우저의 위치로 확인하거나 내 그룹을 예외로 정해 주세요.'
                : code === 'outside'
                  ? '적용하지 않았어요. 지금 허용한 장소 밖에 있어서, 적용하면 나도 로그인할 수 없어요. 장소 안에서 다시 하거나 내 그룹을 예외로 정해 주세요.'
                  : koreanText(save.error, '저장하지 못했어요. 잠시 후 다시 시도하세요.')}
            </span>
            {code === 'needs_browser' ? <PositionCheck label="위치 확인하고 적용" onPassed={() => turn('enforce')} /> : null}
          </AlertDescription>
        </Alert>
      ) : null}
      {own || connection ? (
        <SettingCard>
          <SettingRow
            title="내 접속"
            description={own ? <span className={own.good ? undefined : 'text-warn-text'}>{own.text}</span> : null}
            note={connection ? <span className="wrap-anywhere">{connection}</span> : null}
            stacked
          >
            {own && !own.good && view.self.needsBrowser ? <PositionCheck label="이 브라우저의 위치 확인" onPassed={() => toast.success('허용한 장소 안에 있어요.')} /> : null}
          </SettingRow>
        </SettingCard>
      ) : null}
      <ConfirmDialog
        open={asking}
        title="정한 장소에서만 로그인하게 할까요?"
        description="장소 밖에 있는 사람은 로그인할 수 없게 돼요. 지금 내 접속이 장소 밖이면 적용되지 않아요."
        details={[
          { label: '허용할 곳', value: placeNames(open, 5) },
          { label: '예외 그룹', value: exempt.length ? namesOf(exempt) : '없음. 출장이나 재택 중인 사람도 막혀요.' },
          ...(own ? [{ label: '내 접속', value: own.text }] : []),
        ]}
        confirmLabel="적용"
        pending={false}
        onConfirm={() => {
          setAsking(false)
          turn('enforce')
        }}
        onCancel={() => setAsking(false)}
      />
    </SettingSection>
  )
}

/** Asks this browser where it is; the server then remembers for a while that it is inside a place. */
function PositionCheck({ label, onPassed }: { label: string; onPassed: () => void }) {
  const { data: config } = useQuery(loginConfigQuery)
  const refresh = useRefreshLocation()
  const check = useMutation({
    mutationFn: () => shareLocation(config?.fingerprint ?? null),
    onSuccess: async (outcome) => {
      if (outcome !== 'ok') return void toast.error(FAILED[outcome])
      await refresh()
      onPassed()
    },
  })
  return (
    <Button variant="outline" size="sm" className="max-sm:min-h-10" disabled={check.isPending} onClick={() => check.mutate()}>
      {check.isPending ? <Spinner data-icon="inline-start" /> : null}
      {label}
    </Button>
  )
}
