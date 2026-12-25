import { apiFetch } from '@/lib/api'
import { signWithDevice, type KeyStore } from '@/lib/push-device'

/**
 * Notifications on this browser for the approval device it is (web/public/sw.js shows them). The browser asks for
 * permission only from a tap; turning them on or off is signed with the device's key, so only the device itself
 * can do either.
 */

/** `home-screen`: an iPhone or iPad in a Safari tab, where only WorkPass added to the home screen gets notifications. */
export type NotifySupport = 'ok' | 'home-screen' | 'none'

export type Probe = {
  userAgent: string
  /** Opened from the home screen, as an app of its own. */
  standalone: boolean
  /** An iPad that says it is a Mac. */
  touchMac: boolean
  apis: boolean
}

function browserProbe(): Probe {
  const standalone =
    (typeof matchMedia === 'function' && matchMedia('(display-mode: standalone)').matches) ||
    (navigator as Navigator & { standalone?: boolean }).standalone === true
  return {
    userAgent: navigator.userAgent,
    standalone,
    touchMac: /Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1,
    apis: 'serviceWorker' in navigator && typeof window.PushManager === 'function' && typeof window.Notification === 'function',
  }
}

export function notifySupport(probe: Probe = browserProbe()): NotifySupport {
  const apple = /iPhone|iPad|iPod/.test(probe.userAgent) || probe.touchMac
  if (apple && !probe.standalone) return 'home-screen'
  return probe.apis ? 'ok' : 'none'
}

/** What the browser itself says: `denied` until the person allows it in the browser's settings. */
export function permission(): NotificationPermission | null {
  return typeof window.Notification === 'function' ? Notification.permission : null
}

/** Whether this browser holds a subscription at all (it may still be unknown to the server). */
export async function hasSubscription(): Promise<boolean> {
  try {
    const registration = await navigator.serviceWorker.getRegistration('/')
    return (await registration?.pushManager.getSubscription()) != null
  } catch {
    return false
  }
}

/** What the device signs (src/mfa/push-routes.ts `notificationsMessage`). */
export function notificationsText(deviceId: string, action: 'on' | 'off', signedAt: number, subscription?: { endpoint: string; p256dh: string; auth: string }): string {
  const base = `workpass:push-notify:v1:${deviceId}:${action}:${signedAt}`
  return subscription ? `${base}:${subscription.endpoint}:${subscription.p256dh}:${subscription.auth}` : base
}

function bytes(base64url: string): Uint8Array<ArrayBuffer> {
  const raw = atob(base64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (base64url.length % 4)) % 4))
  return Uint8Array.from(raw, (character) => character.charCodeAt(0))
}

function sameKey(held: ArrayBuffer | null | undefined, wanted: Uint8Array): boolean {
  if (!held) return false
  const view = new Uint8Array(held)
  return view.length === wanted.length && view.every((value, index) => value === wanted[index])
}

const path = (deviceId: string) => `/api/mfa/push/devices/${encodeURIComponent(deviceId)}/notifications`

/** `dismissed`: the browser's question was closed without an answer; it may be asked again. */
export type TurnOn = 'on' | 'denied' | 'dismissed'

/**
 * Turn notifications on for this device. Call it straight from the tap: the browser asks only while the tap is
 * fresh, so the question comes before anything that waits.
 */
export async function turnOnNotifications(input: { deviceId: string; publicKey: string; clockOffset: number }, keys?: KeyStore): Promise<TurnOn> {
  const answer = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission()
  if (answer !== 'granted') return answer === 'denied' ? 'denied' : 'dismissed'
  await navigator.serviceWorker.register('/sw.js', { scope: '/' })
  const registration = await navigator.serviceWorker.ready
  const serverKey = bytes(input.publicKey)
  let subscription = await registration.pushManager.getSubscription()
  // Made for another server key (a new pair on the server): it would never get anything.
  if (subscription && !sameKey(subscription.options.applicationServerKey, serverKey)) {
    await subscription.unsubscribe().catch(() => undefined)
    subscription = null
  }
  subscription ??= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: serverKey })
  const { endpoint, keys: subscriptionKeys } = subscription.toJSON()
  if (!endpoint || !subscriptionKeys?.p256dh || !subscriptionKeys.auth) throw new Error('The browser gave no complete subscription')
  const held = { endpoint, p256dh: subscriptionKeys.p256dh, auth: subscriptionKeys.auth }
  const signedAt = Date.now() + input.clockOffset
  const signature = await signWithDevice(input.deviceId, notificationsText(input.deviceId, 'on', signedAt, held), keys)
  await apiFetch(path(input.deviceId), { method: 'PUT', body: JSON.stringify({ endpoint, keys: { p256dh: held.p256dh, auth: held.auth }, signedAt, signature }) })
  return 'on'
}

/** Turn them off: the server first, so that nothing is sent any more even when the browser keeps its subscription. */
export async function turnOffNotifications(input: { deviceId: string; clockOffset: number }, keys?: KeyStore): Promise<void> {
  const signedAt = Date.now() + input.clockOffset
  const signature = await signWithDevice(input.deviceId, notificationsText(input.deviceId, 'off', signedAt), keys)
  await apiFetch(path(input.deviceId), { method: 'DELETE', body: JSON.stringify({ signedAt, signature }) })
  try {
    const registration = await navigator.serviceWorker.getRegistration('/')
    await (await registration?.pushManager.getSubscription())?.unsubscribe()
  } catch {
    // The server sends nothing any more either way.
  }
}

export function sendTestNotification(deviceId: string): Promise<{ result: 'sent' }> {
  return apiFetch(`${path(deviceId)}/test`, { method: 'POST', body: '{}' })
}

export type Platform = 'ios' | 'android' | 'mac-safari' | 'other'

/** Which settings to point to when the browser blocks notifications. */
export function platformOf(userAgent: string, touchMac = false): Platform {
  if (/iPhone|iPad|iPod/.test(userAgent) || touchMac) return 'ios'
  if (/Android/.test(userAgent)) return 'android'
  if (/Macintosh/.test(userAgent) && /Safari\//.test(userAgent) && !/Chrome\/|Chromium\/|Edg\/|Firefox\//.test(userAgent)) return 'mac-safari'
  return 'other'
}

/** How to allow them again, where the browser keeps it. */
export const UNBLOCK: Record<Platform, string> = {
  ios: 'iPhone 설정 > 알림 > WorkPass에서 알림 허용을 켠 뒤 다시 누르세요.',
  android: '주소창의 사이트 설정 아이콘을 누르고 권한 > 알림을 허용한 뒤 다시 누르세요.',
  'mac-safari': 'Safari 설정 > 웹사이트 > 알림에서 이 사이트를 허용으로 바꾼 뒤 다시 누르세요.',
  other: '주소창 왼쪽의 사이트 정보 아이콘을 누르고 알림을 허용으로 바꾼 뒤 다시 누르세요.',
}
