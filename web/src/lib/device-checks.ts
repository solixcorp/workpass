import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

/** GET /api/admin/usage/device-checks: our own count of Fingerprint identifications this usage month. */
export type DeviceCheckUsage = {
  /** False when the server has no Fingerprint key: there is nothing to count, and nothing is shown. */
  configured: boolean
  cycleStart: string
  nextStart: string
  billingDay: number
  used: number
  limit: number
  percent: number
  refusedQuota: number
  refusedRate: number
  lastRefusalAt: string | null
  fallback: { active: boolean; reason: 'limit' | 'manual' | null; manualBy: string | null; manualAt: string | null }
}

export const DEVICE_CHECK_USAGE = '/api/admin/usage/device-checks'

export const deviceCheckUsageQuery = queryOptions({
  queryKey: ['admin', 'device-checks', 'usage'],
  queryFn: () => apiFetch<DeviceCheckUsage>(DEVICE_CHECK_USAGE),
})

export const usageLevel = (usage: Pick<DeviceCheckUsage, 'percent' | 'fallback'>): 'normal' | 'warning' | 'full' =>
  usage.fallback.active || usage.percent >= 100 ? 'full' : usage.percent >= 80 ? 'warning' : 'normal'

/** "1월 1일": the day the next usage month starts, as the server counts it (UTC). */
export function restartDay(iso: string): string {
  const day = new Date(iso)
  return `${day.getUTCMonth() + 1}월 ${day.getUTCDate()}일`
}

export const FULL_TEXT = '이번 달 한도를 다 썼어요. 지금은 무료 공개 버전으로 기기를 확인해요. VPN, 프록시 같은 신호는 다음 달까지 알 수 없어요.'
