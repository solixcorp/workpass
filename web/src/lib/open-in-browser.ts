import type { DeviceBrowser, DeviceOs } from '../../../src/users/device'

/**
 * Links that open one of our own pages in another browser on the same phone, from a fixed table. Only this origin
 * and these paths can be opened: nothing from the address bar goes into a link, and nothing in it is secret.
 *
 * iOS (each browser's own scheme, docs/design/ciba.md has the evidence):
 * - Safari `x-safari-https://` from iOS 17 (not documented by Apple; reported working on 17 and 18, not on 16).
 * - Chrome `googlechromes://` (Google, "Opening links in Chrome for iOS").
 * - Firefox `firefox://open-url?url=` (Mozilla's firefox-ios URL scheme).
 * - Edge `microsoft-edge-https://` (registered by the app; no Microsoft page).
 * - Whale and Opera are left out: Whale's `whale://` opens the app without the address; Opera Touch is gone.
 * Android: an `intent:` link to the browser's package, which Chromium browsers and Firefox follow; without the
 * app installed, the same page opens where it is (S.browser_fallback_url).
 *
 * A scheme the phone does not know does nothing at all, so the page offers the address to copy as well.
 */

export const OPEN_PATHS = { approvals: '/a', ciba: '/ciba', devices: '/security?view=push', phone: '/phone' } as const
export type OpenPath = keyof typeof OPEN_PATHS

const IOS: Partial<Record<DeviceBrowser, (url: URL) => string | null>> = {
  safari: (url) => (url.protocol === 'https:' ? `x-safari-https://${url.host}${url.pathname}${url.search}` : null),
  chrome: (url) => `${url.protocol === 'https:' ? 'googlechromes' : 'googlechrome'}://${url.host}${url.pathname}${url.search}`,
  firefox: (url) => `firefox://open-url?url=${encodeURIComponent(url.href)}`,
  edge: (url) => `microsoft-edge-${url.protocol === 'https:' ? 'https' : 'http'}://${url.host}${url.pathname}${url.search}`,
}

const ANDROID: Partial<Record<DeviceBrowser, string>> = {
  chrome: 'com.android.chrome',
  samsung: 'com.sec.android.app.sbrowser',
  firefox: 'org.mozilla.firefox',
  edge: 'com.microsoft.emmx',
  whale: 'com.naver.whale',
  opera: 'com.opera.browser',
}

/** The plain address of one of the pages, for copying or a QR code. */
export function pageAddress(origin: string, path: OpenPath): string {
  return new URL(OPEN_PATHS[path], new URL(origin).origin).href
}

/** A link that opens the page in `browser` on a phone with `os`, or null when there is none to rely on. */
export function openLink(os: DeviceOs | null | undefined, browser: DeviceBrowser | null | undefined, origin: string, path: OpenPath): string | null {
  if (!browser) return null
  const url = new URL(pageAddress(origin, path))
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  if (os === 'ios' || os === 'ipados') return IOS[browser]?.(url) ?? null
  if (os === 'android') {
    const app = ANDROID[browser]
    if (!app) return null
    return `intent://${url.host}${url.pathname}${url.search}#Intent;scheme=${url.protocol.slice(0, -1)};package=${app};S.browser_fallback_url=${encodeURIComponent(url.href)};end`
  }
  return null
}

const NAMES: Record<DeviceBrowser, string> = {
  safari: 'Safari', chrome: 'Chrome', firefox: 'Firefox', edge: 'Edge', samsung: '삼성 인터넷', whale: '웨일', opera: 'Opera',
  kakaotalk: '카카오톡', naver: '네이버 앱', line: 'LINE', instagram: '인스타그램', facebook: '페이스북',
}

export function browserName(browser: DeviceBrowser | null | undefined): string {
  return browser ? NAMES[browser] : '브라우저'
}

/** "내 iPhone의 홈 화면 WorkPass", or the name alone when it says so already ("내 iPhone (홈 화면)"). */
export function homeScreenApp(label: string): string {
  return label.includes('홈 화면') ? label : `${label}의 홈 화면 WorkPass`
}

/** "내 iPhone의 Safari": the device's own name first, its browser after, unless the name says it already. */
export function deviceAndBrowser(label: string, browser: DeviceBrowser | null | undefined): string {
  if (!browser) return label
  const name = NAMES[browser]
  return label.toLowerCase().includes(name.toLowerCase()) ? label : `${label}의 ${name}`
}
