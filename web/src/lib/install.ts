import { iosVersion } from '../../../src/users/device-model'
import { onComputer, thisBrowser, type ThisBrowser } from '@/lib/approval-place'
import { browserName } from '@/lib/open-in-browser'

/**
 * Installing WorkPass as an app on a phone or tablet (web/public/manifest.webmanifest). Android browsers can put
 * their own install window up from a button, once they have offered it to the page; iPhone and iPad have no such
 * thing, so there the steps are said instead.
 */

/** `beforeinstallprompt`: Chromium's offer, kept until a button asks for its window. */
type InstallOffer = Event & { prompt: () => Promise<unknown>; userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }> }

let offer: InstallOffer | null = null
let installed = false
const listeners = new Set<() => void>()
const changed = () => listeners.forEach((listener) => listener())

export function subscribeInstall(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

export const installOffered = () => offer !== null
export const justInstalled = () => installed

/** Called once, before the first render: the offer comes early and only once. */
export function startInstall(): void {
  const ua = navigator.userAgent
  // The app is for phones and tablets: without its manifest a computer's browser offers no install.
  if (onComputer(thisBrowser(), navigator.platform, navigator.maxTouchPoints)) {
    document.querySelector('link[rel="manifest"]')?.remove()
    return
  }
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault()
    offer = event as InstallOffer
    changed()
  })
  window.addEventListener('appinstalled', () => {
    offer = null
    installed = true
    snooze(365)
    changed()
  })
  // Some Android browsers offer to install only a page with a service worker. It caches nothing (web/public/sw.js).
  if (/Android/.test(ua)) void navigator.serviceWorker?.register('/sw.js', { scope: '/' }).catch(() => undefined)
}

/** The browser's own install window. False when there was none to show. */
export async function promptInstall(): Promise<boolean> {
  const held = offer
  if (!held) return false
  // One offer opens one window.
  offer = null
  try {
    await held.prompt()
    await held.userChoice
    return true
  } catch {
    return false
  } finally {
    changed()
  }
}

const LATER = 'workpass:install-later'

export function snoozed(now = Date.now(), key = LATER): boolean {
  try {
    return Number(localStorage.getItem(key)) > now
  } catch {
    return false
  }
}

/** "나중에": not asked again for this many days. */
export function snooze(days = 14, now = Date.now(), key = LATER): void {
  try {
    localStorage.setItem(key, String(now + days * 24 * 60 * 60 * 1000))
  } catch {
    // A private window is asked again next time.
  }
}

/**
 * The steps in the browser's own menus, for when there is no install window to put up. In an app's own browser
 * (카카오톡) nothing can be installed: the page has to be opened in the phone's browser first.
 */
export function installSteps(here: ThisBrowser, userAgent: string): string[] {
  const ios = here.os === 'ios' || here.os === 'ipados'
  const phoneBrowser = ios ? 'Safari' : 'Chrome'
  if (here.inApp) return [`${browserName(here.browser)} 안에서는 설치할 수 없어요. ${phoneBrowser}에서 WorkPass를 여세요.`]
  if (ios) return [shareStep(here, userAgent), '‘홈 화면에 추가’를 누르고 ‘추가’를 누르세요. 안 보이면 ‘더 보기’를 먼저 누르세요.']
  if (here.browser === 'samsung') return ['아래쪽 메뉴(≡)를 누르세요.', '‘현재 페이지 추가’를 누르고 ‘홈 화면’을 고르세요.']
  return ['주소창 옆의 메뉴(⋮)를 누르세요.', '‘앱 설치’ 또는 ‘홈 화면에 추가’를 누르세요.']
}

/** Safari moved its share button in iOS 26 and again in iOS 27; other browsers keep it beside the address. */
function shareStep(here: ThisBrowser, userAgent: string): string {
  if (here.browser !== 'safari') return '주소창 옆의 공유 버튼을 누르세요.'
  const { version, sure } = iosVersion(userAgent)
  const major = version && sure ? Number.parseInt(version, 10) : null
  const iPad = here.os === 'ipados'
  if (major !== null && major < 26) return `${iPad ? '위쪽' : '아래쪽'}의 공유 버튼을 누르세요.`
  if (iPad) return '위쪽의 공유 버튼을 누르세요.'
  const menu = major === 26 ? '주소창 오른쪽의 ⋯ 버튼' : '주소창 왼쪽의 메뉴 버튼'
  return `${menu}을 누르고 ‘공유’를 누르세요. 공유 버튼이 바로 보이면 그 버튼을 누르세요.`
}
