import { useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { SettingCard, SettingRow, SwitchRow } from '@/components/setting-row'
import { apiFetch } from '@/lib/api'
import { DEVICE_CHECK_USAGE, deviceCheckUsageQuery, FULL_TEXT, restartDay, usageLevel, type DeviceCheckUsage } from '@/lib/device-checks'
import { formatDateTime } from '@/lib/format'

const number = (value: number) => value.toLocaleString('ko-KR')

/**
 * This month's device checks by our own count: the bar, when it starts again, and what to know at 80% and 100%.
 * Fingerprint's dashboard has the exact figure; this says so.
 */
export function DeviceCheckMeter({ usage }: { usage: DeviceCheckUsage }) {
  const level = usageLevel(usage)
  const left = Math.max(0, usage.limit - usage.used)
  return (
    <div className="flex flex-col gap-2">
      <p className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm text-ink">
        <span>
          이번 달 기기 확인 <span className="font-medium tabular-nums">{number(usage.used)} / {number(usage.limit)}회</span>
        </span>
        <span className="text-xs text-ink-3 tabular-nums">{restartDay(usage.nextStart)}에 다시 시작해요</span>
      </p>
      <div
        role="progressbar"
        aria-label="이번 달 기기 확인"
        aria-valuemin={0}
        aria-valuemax={usage.limit}
        aria-valuenow={Math.min(usage.used, usage.limit)}
        aria-valuetext={`${number(usage.used)} / ${number(usage.limit)}회`}
        className="h-1.5 overflow-hidden rounded-full bg-surface-3"
      >
        <div className={`h-full rounded-full ${level === 'normal' ? 'bg-ink-3' : 'bg-warn'}`} style={{ width: `${Math.min(100, usage.percent)}%` }} />
      </div>
      {level === 'full' ? (
        <p className="text-[13px] text-pretty text-warn-text">
          {usage.fallback.reason === 'manual' ? '관리자가 이번 달 남은 동안 무료 공개 버전으로 바꿨어요. VPN, 프록시 같은 신호는 다음 달까지 알 수 없어요.' : FULL_TEXT}
        </p>
      ) : level === 'warning' ? (
        <p className="text-[13px] text-pretty text-warn-text">이번 달 한도의 80%를 넘었어요. 남은 횟수는 {number(left)}회예요.</p>
      ) : null}
      {usage.refusedQuota > 0 && usage.fallback.reason !== 'limit' ? (
        <p className="text-[13px] text-pretty text-ink-2">
          브라우저가 Fingerprint에서 한도 때문에 {number(usage.refusedQuota)}번 거절당했다고 알려 왔어요. 우리 집계보다 많이 쓰였다면 공개 키가 다른 곳에서 쓰였을 수 있어요.
        </p>
      ) : null}
      <p className="text-xs text-pretty text-ink-3">
        우리 서버가 센 수예요. 정확한 수는 Fingerprint 대시보드에서 볼 수 있어요. 한 달은 매월 {usage.billingDay}일 오전 9시에 시작해요.
      </p>
    </div>
  )
}

/** In the device-check settings: the meter, and the full administrator's switch for the rest of this month. */
export function DeviceCheckUsageSettings({ usage }: { usage: DeviceCheckUsage }) {
  const queryClient = useQueryClient()
  const change = useMutation({
    mutationFn: (on: boolean) => apiFetch<DeviceCheckUsage>(`${DEVICE_CHECK_USAGE}/fallback`, { method: 'PUT', body: JSON.stringify({ on }) }),
    onSuccess: (next, on) => {
      queryClient.setQueryData(deviceCheckUsageQuery.queryKey, next)
      toast.success(on ? '이번 달 남은 동안 무료 공개 버전으로 기기를 확인해요.' : '다시 Fingerprint로 기기를 확인해요.')
    },
    onError: () => toast.error('바꾸지 못했어요. 잠시 뒤 다시 시도하세요.'),
  })
  const byLimit = usage.fallback.reason === 'limit'
  const on = change.isPending ? change.variables : usage.fallback.active
  return (
    <SettingCard>
      <div className="px-4 py-3.5">
        <DeviceCheckMeter usage={usage} />
      </div>
      {byLimit ? (
        <SettingRow
          title="무료 공개 버전으로 확인"
          description={`한도를 다 써서 켜져 있어요. ${restartDay(usage.nextStart)}에 저절로 꺼져요.`}
        >
          <span className="text-[13px] whitespace-nowrap text-ink-3">켜짐</span>
        </SettingRow>
      ) : (
        <SwitchRow
          id="device-check-fallback"
          title="이번 달 남은 동안 무료 공개 버전으로 확인"
          description={`Fingerprint가 한도를 이유로 거절하는데 우리 집계가 아직 모자랄 때 켜요. ${restartDay(usage.nextStart)}에 저절로 꺼져요.`}
          note={usage.fallback.manualAt ? `${usage.fallback.manualBy ?? '관리자'}가 ${formatDateTime(usage.fallback.manualAt)}에 켰어요.` : undefined}
          checked={Boolean(on)}
          saving={change.isPending}
          onChange={(next) => change.mutate(next)}
        />
      )}
    </SettingCard>
  )
}
