import { ApiError, apiFetch } from '@/lib/api'

export type ShareOutcome = 'ok' | 'outside' | 'inaccurate' | 'blocked' | 'unavailable' | 'rate_limited'

function request(options: PositionOptions): Promise<GeolocationPosition> {
  return new Promise((resolve, reject) => {
    navigator.geolocation.getCurrentPosition(resolve, reject, options)
  })
}

/**
 * The browser's own position, once the person allows it.
 *
 * A precise fix (GPS or Wi-Fi) is tried first. Desktop browsers often cannot
 * produce one right away (macOS reports kCLErrorLocationUnknown as
 * POSITION_UNAVAILABLE), so a coarser network-based fix is tried next. A
 * denied permission is not retried.
 */
export async function currentPosition(): Promise<GeolocationPosition> {
  if (!('geolocation' in navigator)) throw new Error('unsupported')
  try {
    return await request({ enableHighAccuracy: true, timeout: 10_000, maximumAge: 0 })
  } catch (error) {
    if ((error as GeolocationPositionError)?.code === 1) throw error
  }
  return request({ enableHighAccuracy: false, timeout: 20_000, maximumAge: 60_000 })
}

/** Plain-language reason a position could not be read, for the person who asked for it. */
export function positionFailureMessage(error: unknown): string {
  const code = (error as GeolocationPositionError | undefined)?.code
  if (code === 1) return '브라우저가 위치 공유를 허용하지 않았어요. 주소창의 위치 권한을 허용한 뒤 다시 시도하세요.'
  if (code === 2) return '기기가 현재 위치를 알아내지 못했어요. Mac은 시스템 설정 → 개인정보 보호 및 보안 → 위치 서비스에서 브라우저를 켜고, Wi-Fi를 켠 상태로 잠시 후 다시 시도하세요. 급하면 위도와 경도를 직접 입력할 수 있어요.'
  if (code === 3) return '위치를 읽는 데 시간이 너무 오래 걸렸어요. 잠시 후 다시 시도하세요.'
  if ((error as Error | undefined)?.message === 'unsupported') return '이 브라우저는 위치 기능을 지원하지 않아요.'
  return '현재 위치를 가져오지 못했어요.'
}

/**
 * Report a position to the server, which keeps only whether it is inside an
 * allowed place (as a short-lived cookie). A failed request is thrown.
 */
export async function sendPosition({ coords }: GeolocationPosition, signal?: AbortSignal): Promise<Exclude<ShareOutcome, 'blocked'>> {
  let body: { ok?: boolean; reason?: string } | null
  try {
    body = await apiFetch('/api/location/proof', {
      method: 'POST',
      signal,
      body: JSON.stringify({ latitude: coords.latitude, longitude: coords.longitude, accuracy: coords.accuracy }),
    })
  } catch (error) {
    if (!(error instanceof ApiError) || error.status >= 500) throw error
    body = error.body as typeof body
  }
  if (body?.ok) return 'ok'
  // The server answers every refused position the same way (outside, too
  // imprecise, or not matching the network), so it cannot be used to map
  // where the places are. It reads as "not inside an allowed place".
  if (body?.reason === 'not_verified') return 'outside'
  if (body?.reason === 'rate_limited') return body.reason
  return 'unavailable'
}

/** Why the browser gave no position. */
export function positionOutcome(error: unknown): 'blocked' | 'unavailable' {
  return (error as GeolocationPositionError)?.code === 1 ? 'blocked' : 'unavailable'
}

/** Ask the browser where it is and report that to the server, in one go. */
export async function shareLocation(): Promise<ShareOutcome> {
  let position: GeolocationPosition
  try {
    position = await currentPosition()
  } catch (error) {
    return positionOutcome(error)
  }
  return sendPosition(position).catch(() => 'unavailable')
}
