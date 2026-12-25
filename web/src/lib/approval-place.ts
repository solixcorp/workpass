import { deviceDetails, type DeviceBrowser, type DeviceKind, type DeviceOs } from '../../../src/users/device'
import { openLink, type OpenPath } from '@/lib/open-in-browser'

/**
 * Where a request can be approved, seen from the browser it was opened in (the approval pages: /a, /ciba). Only a
 * phone or tablet approves, with the key of an approval device that this very browser holds. Anywhere else the page
 * says where to go instead, and takes the person there when a link can:
 * - `open`: the same phone, another browser that holds a key (an app's own browser too): a link opens it there.
 * - `home-screen`: WorkPass added to an iPhone's home screen holds it. Its storage is its own and no link opens it.
 * - `key-missing`: this browser was registered, but its key is gone (site data cleared, a private window, another
 *   profile). Nothing to open: register it again.
 * - `elsewhere`: another device, or a computer looking at it: say which, and what was sent there.
 * Free of React and of the browser, so every case can be tested.
 */

export type ThisBrowser = {
  kind: DeviceKind
  os: DeviceOs | null
  browser: DeviceBrowser | null
  inApp: boolean
  /** Opened from the home screen, as an app of its own. */
  standalone: boolean
}

export function isStandalone(): boolean {
  return (
    (typeof matchMedia === 'function' && matchMedia('(display-mode: standalone)').matches) ||
    (navigator as Navigator & { standalone?: boolean }).standalone === true
  )
}

export type Seen = {
  userAgent: string
  touchPoints: number
  /** Whether the engine knows `-webkit-touch-callout`: WebKit on iOS and iPadOS only. */
  touchCallout: boolean
  platform: string
  /** The graphics chip the page draws with, where it is told. */
  renderer: string
}

/**
 * A computer showing itself as a phone, as a browser's device emulation does: an "iPhone" that is not WebKit on iOS,
 * or an "Android" with a computer's system or graphics. It gets the computer's screens (src/mfa/device-kind.ts has
 * the server's half).
 */
export function pretendingPhone(seen: Seen): boolean {
  if (/iPhone|iPad|iPod/.test(seen.userAgent) || (/Macintosh/.test(seen.userAgent) && seen.touchPoints > 1)) return !seen.touchCallout
  if (/Android/.test(seen.userAgent)) {
    return /^(?:Win|Mac)/.test(seen.platform) || /SwiftShader|llvmpipe|GeForce|Radeon|Direct3D|Apple M\d|Intel/i.test(seen.renderer)
  }
  return false
}

let pretended: boolean | undefined

function lookedThrough(): boolean {
  if (pretended !== undefined) return pretended
  let renderer = ''
  if (/Android/.test(navigator.userAgent)) {
    try {
      const gl = document.createElement('canvas').getContext('webgl')
      const info = gl?.getExtension('WEBGL_debug_renderer_info')
      if (gl && info) renderer = String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL))
      gl?.getExtension('WEBGL_lose_context')?.loseContext()
    } catch {
      // Told nothing: taken at its word.
    }
  }
  pretended = pretendingPhone({
    userAgent: navigator.userAgent,
    touchPoints: navigator.maxTouchPoints ?? 0,
    touchCallout: typeof CSS === 'undefined' || CSS.supports('-webkit-touch-callout', 'none'),
    platform: navigator.platform ?? '',
    renderer,
  })
  return pretended
}

/** This browser, the way the server reads the enrolling one (src/users/device.ts), with what only the page knows. */
export function thisBrowser(probe?: { userAgent: string; touchPoints: number; standalone: boolean }): ThisBrowser {
  const { userAgent, touchPoints, standalone } = probe ?? {
    userAgent: navigator.userAgent,
    touchPoints: navigator.maxTouchPoints ?? 0,
    standalone: isStandalone(),
  }
  const details = deviceDetails(userAgent, { touchPoints })
  return { ...details, ...(!probe && lookedThrough() ? { kind: 'computer' as const } : {}), standalone }
}

/**
 * A computer's browser, not a phone or a tablet that asks for desktop sites (a large Android tablet does: its
 * system still says ARM). WorkPass is not used as an installed app on one (features/install/desktop-app-gate.tsx).
 */
export function onComputer(here: Pick<ThisBrowser, 'kind'>, platform: string, touchPoints: number): boolean {
  return here.kind === 'computer' && !(touchPoints > 1 && /Linux (?:arm|aarch)/.test(platform))
}

/** A registered approval device, as GET /api/mfa/push/devices lists it. */
export type Registered = {
  id: string
  label: string
  kind?: DeviceKind
  usable?: boolean
  os?: DeviceOs | null
  browser?: DeviceBrowser | null
  standalone?: boolean
}

export type Spot =
  | { kind: 'open'; label: string; browser: DeviceBrowser | null; link: string | null }
  | { kind: 'home-screen'; label: string }
  | { kind: 'key-missing'; label: string; browser: DeviceBrowser | null; standalone: boolean }
  | { kind: 'elsewhere'; label: string; browser: DeviceBrowser | null; standalone: boolean }

export type Place =
  | { state: 'here'; deviceId: string }
  /** No phone or tablet is registered: this one could be (not on a computer). */
  | { state: 'none'; computer: boolean }
  | { state: 'elsewhere'; computer: boolean; spots: Spot[] }

const ORDER: Record<Spot['kind'], number> = { open: 0, 'home-screen': 1, 'key-missing': 2, elsewhere: 3 }
const family = (os: DeviceOs | null | undefined) => (os === 'ios' || os === 'ipados' ? 'ios' : os ?? null)

const approves = (device: Registered) => device.usable ?? (device.kind === 'phone' || device.kind === 'tablet')

function spotOf(device: Registered, here: ThisBrowser, origin: string, path: OpenPath): Spot {
  const browser = device.browser ?? null
  const standalone = device.standalone === true
  // A computer reaches no phone with a link, and a phone of another system is another phone.
  if (here.kind === 'computer' || !device.os || family(device.os) !== family(here.os)) return { kind: 'elsewhere', label: device.label, browser, standalone }
  if (standalone) return here.standalone ? { kind: 'key-missing', label: device.label, browser, standalone } : { kind: 'home-screen', label: device.label }
  if (!here.inApp && !here.standalone && browser === here.browser) return { kind: 'key-missing', label: device.label, browser, standalone }
  return { kind: 'open', label: device.label, browser, link: openLink(device.os, browser, origin, path) }
}

/**
 * `held`: the device ids this browser holds keys for. `path`: the page to open elsewhere, one of a fixed few (never
 * the address bar's own).
 */
export function approvalPlace(input: { here: ThisBrowser; devices: readonly Registered[]; held: readonly string[]; origin: string; path: OpenPath }): Place {
  const devices = input.devices.filter(approves)
  const mine = devices.find((device) => input.held.includes(device.id))
  if (mine && input.here.kind !== 'computer') return { state: 'here', deviceId: mine.id }
  if (!devices.length) return { state: 'none', computer: input.here.kind === 'computer' }
  const spots = devices
    .map((device) => spotOf(device, input.here, input.origin, input.path))
    .sort((a, b) => ORDER[a.kind] - ORDER[b.kind])
  return { state: 'elsewhere', computer: input.here.kind === 'computer', spots }
}
