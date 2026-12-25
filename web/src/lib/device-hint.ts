import { chipOf, DEVICE_COOKIE, deviceLabel, deviceModel, encodeHint, IPHONE_NAMES, iphoneCandidates, parseHint, type DeviceHint } from '../../../src/users/device-model'

/**
 * Tells the server which device this is (src/users/device-model.ts), in a cookie of our own that every request
 * carries: only what names the model, nothing that tells one owner's device from another's of the same model.
 */

const PICKED = 'workpass:iphone'

type HighEntropy = { getHighEntropyValues?: (hints: string[]) => Promise<{ model?: string; platformVersion?: string }> }

function pickedIphone(): string | undefined {
  try {
    const name = localStorage.getItem(PICKED)
    return name && IPHONE_NAMES.includes(name) ? name : undefined
  } catch {
    return undefined
  }
}

/** The graphics chip names a Mac's. Asked on a Mac only: it takes a drawing context, given back at once. */
function macChip(): string | undefined {
  if (!/Macintosh/.test(navigator.userAgent) || navigator.maxTouchPoints > 1) return undefined
  try {
    const gl = document.createElement('canvas').getContext('webgl')
    const info = gl?.getExtension('WEBGL_debug_renderer_info')
    const chip = gl && info ? chipOf(String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL))) : undefined
    gl?.getExtension('WEBGL_lose_context')?.loseContext()
    return chip
  } catch {
    return undefined
  }
}

/** What the page can see at once, without asking the browser for its model. */
function visible(): DeviceHint {
  const [short, long] = [screen.width, screen.height].sort((a, b) => a - b) as [number, number]
  const picked = pickedIphone()
  return { screen: [Math.round(short), Math.round(long), Math.round(devicePixelRatio * 100) / 100], touch: navigator.maxTouchPoints, ...(picked ? { picked } : {}) }
}

let known: DeviceHint = {}

function keep(hint: DeviceHint): void {
  // Through the reader: what the server would leave out is left out here too, and both name the device alike.
  known = parseHint(encodeHint(hint))
  document.cookie = `${DEVICE_COOKIE}=${encodeHint(known)}; path=/; max-age=${180 * 24 * 3600}; samesite=lax${location.protocol === 'https:' ? '; secure' : ''}`
}

/** Everything the browser tells of its model. Never fails: what it does not tell is left out. */
export async function readDevice(): Promise<DeviceHint> {
  const hint: DeviceHint = { ...visible(), chip: macChip() }
  try {
    const data = await (navigator as Navigator & { userAgentData?: HighEntropy }).userAgentData?.getHighEntropyValues?.(['model', 'platformVersion'])
    if (data?.model) hint.model = data.model
    if (data?.platformVersion) hint.system = data.platformVersion
  } catch {
    // The rest still says something.
  }
  keep(hint)
  return known
}

export function startDeviceHint(): void {
  try {
    keep(visible())
    void readDevice().catch(() => undefined)
  } catch {
    // Without it the User-Agent names the device, more roughly.
  }
}

/** This browser as the records name it: "Galaxy S24 Ultra · Chrome 138". */
export const thisDevice = (): string => deviceLabel(navigator.userAgent, deviceModel(navigator.userAgent, known))

/** The iPhones to choose from: those with this screen, or all of them when it is enlarged. One, or one picked, needs no choice. */
export function iphoneChoices(hint: DeviceHint): string[] {
  const names = iphoneCandidates(navigator.userAgent, hint)
  return names.length ? names : [...IPHONE_NAMES]
}

/** The iPhone its owner says it is: kept in this browser, and named so in the records from now on. */
export function pickIphone(name: string): void {
  try {
    localStorage.setItem(PICKED, name)
  } catch {
    // A private window forgets it; the approval device still has the name.
  }
  keep({ ...known, picked: name })
}
