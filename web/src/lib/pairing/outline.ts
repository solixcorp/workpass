import type { PairingPhone, ScreenSize } from '../../../../src/mfa/pairing-contract'
import { IPHONE_NAMES, IPHONES as SCREENS, oneOf } from '../../../../src/users/device-model'
import { IPHONE_FRAMES, iphoneFrameKey, type IphoneFrameKey } from './iphone-frames'

type Body = readonly [widthMm: number, heightMm: number, radiusMm: number]
export type LensPosition = { x: number; y: number }
type RelativeBox = { left: number; top: number; width: number; height: number }
const TOP_RIGHT: LensPosition = { x: 0.88, y: 0.075 }
// Apple technical specifications give width and height. Corner radii are estimates.
const IPHONES: Readonly<Record<string, Body>> = {
  'iPhone SE (1세대)': [58.6, 123.8, 8], 'iPhone SE (2세대)': [67.3, 138.4, 9], 'iPhone SE (3세대)': [67.3, 138.4, 9],
  'iPhone 7': [67.1, 138.3, 9], 'iPhone 7 Plus': [77.9, 158.2, 10],
  'iPhone 8': [67.3, 138.4, 9], 'iPhone 8 Plus': [78.1, 158.4, 10],
  'iPhone X': [70.9, 143.6, 10], 'iPhone XS': [70.9, 143.6, 10], 'iPhone XS Max': [77.4, 157.5, 11], 'iPhone XR': [75.7, 150.9, 11],
  'iPhone 11': [75.7, 150.9, 11], 'iPhone 11 Pro': [71.4, 144, 10], 'iPhone 11 Pro Max': [77.8, 158, 11],
  'iPhone 12 mini': [64.2, 131.5, 10], 'iPhone 12': [71.5, 146.7, 11], 'iPhone 12 Pro': [71.5, 146.7, 11], 'iPhone 12 Pro Max': [78.1, 160.8, 11],
  'iPhone 13 mini': [64.2, 131.5, 10], 'iPhone 13': [71.5, 146.7, 11], 'iPhone 13 Pro': [71.5, 146.7, 11], 'iPhone 13 Pro Max': [78.1, 160.8, 11],
  'iPhone 14': [71.5, 146.7, 11], 'iPhone 14 Plus': [78.1, 160.8, 11], 'iPhone 14 Pro': [71.5, 147.5, 11], 'iPhone 14 Pro Max': [77.6, 160.7, 12],
  'iPhone 15': [71.6, 147.6, 11], 'iPhone 15 Plus': [77.8, 160.9, 12], 'iPhone 15 Pro': [70.6, 146.6, 11], 'iPhone 15 Pro Max': [76.7, 159.9, 12],
  'iPhone 16': [71.6, 147.6, 11], 'iPhone 16 Plus': [77.8, 160.9, 12], 'iPhone 16 Pro': [71.5, 149.6, 11], 'iPhone 16 Pro Max': [77.6, 163, 12],
  'iPhone 16e': [71.5, 146.7, 11], 'iPhone 17e': [71.5, 146.7, 11], 'iPhone Air': [74.7, 156.2, 12],
  'iPhone 17': [71.5, 149.6, 11], 'iPhone 17 Pro': [71.9, 150, 11], 'iPhone 17 Pro Max': [78, 163.4, 12],
  'iPhone 18 Pro': [71.9, 150, 11], 'iPhone 18 Pro Max': [78, 163.4, 12],
}

// Prefer a common full-size body with artwork when several models share a screen.
const DEFAULTS = ['iPhone 13', 'iPhone 11 Pro', 'iPhone 15', 'iPhone 15 Plus', 'iPhone 16 Pro', 'iPhone 16 Pro Max', 'iPhone 14 Plus', 'iPhone 8 Plus']

function closestIphone(phone: PairingPhone): string {
  const candidates = iphoneCandidatesFor(phone)
  if (candidates.length) return typical(candidates)

  // Display Zoom can report another size in points. Prefer similar proportions, then size and density.
  let best = 'iPhone 13', distance = Infinity
  for (const [key, models] of Object.entries(SCREENS)) {
    const [width, height, ratio] = key.split(/[x@]/).map(Number) as [number, number, number]
    const score = 4 * Math.abs(Math.log((width / height) / (phone.width / phone.height)))
      + Math.abs(Math.log(height / phone.height)) + 0.1 * Math.abs(ratio - phone.pixelRatio)
    if (score < distance) {
      best = typical(models.map(([name]) => name))
      distance = score
    }
  }
  return best
}

export function iphoneCandidatesFor(phone: PairingPhone): string[] {
  if (phone.os !== 'ios' || phone.model === 'iPod touch') return []
  const names = SCREENS[`${phone.width}x${phone.height}@${phone.pixelRatio}`]?.map(([name]) => name) ?? []
  if (names.includes(phone.model)) return [phone.model]
  // Claim narrows the list by iOS. Recover that range from already-issued status labels.
  for (let start = 0; start < names.length; start++) {
    for (let end = names.length; end > start; end--) {
      const possible = names.slice(start, end)
      if (oneOf(possible) === phone.model) return IPHONE_NAMES.filter(name => possible.includes(name))
    }
  }
  return IPHONE_NAMES.filter(name => names.includes(name))
}

function typical(names: string[]): string {
  return DEFAULTS.find(name => names.includes(name)) ?? IPHONE_NAMES.find(name => names.includes(name))!
}

// Use the closest available bezel when the exact artwork is missing.
function fallbackFrame(model: string): IphoneFrameKey {
  if (model === 'iPhone 7 Plus') return 'iphone8plus'
  if (model === 'iPhone 7' || model.startsWith('iPhone SE')) return 'iphone8'
  return 'iphone14'
}

const IPADS: Readonly<Record<string, Body>> = {
  '744x1133': [134.8, 195.4, 9], '768x1024': [169.5, 240, 7], '810x1080': [174.1, 250.6, 7],
  '820x1180': [179.5, 248.6, 10], '834x1112': [174.1, 250.6, 7], '834x1194': [178.5, 247.6, 10],
  '834x1210': [177.5, 249.7, 10], '1024x1366': [215, 280.6, 10], '1032x1376': [215.5, 281.6, 10],
}
const GALAXY: Readonly<Record<string, readonly [body: Body, lens: LensPosition]>> = {
  'Galaxy S26 Ultra': [[78.1, 163.6, 7], TOP_RIGHT], 'Galaxy S25 Ultra': [[77.6, 162.8, 7], TOP_RIGHT],
  'Galaxy S24 Ultra': [[79, 162.3, 4], TOP_RIGHT], 'Galaxy S23 Ultra': [[78.1, 163.4, 4], TOP_RIGHT],
  'Galaxy S24': [[70.6, 147, 10], TOP_RIGHT], 'Galaxy S23': [[70.9, 146.3, 10], TOP_RIGHT],
  'Galaxy S10': [[70.4, 149.9, 9], { x: 0.57, y: 0.11 }],
  'Galaxy Tab S9': [[165.8, 254.3, 8], { x: 0.93, y: 0.065 }],
  'Galaxy Tab S9 Ultra': [[208.6, 326.4, 8], { x: 0.94, y: 0.055 }],
}

export type PairingOutline = {
  assumed: boolean
  shape: 'iphone' | 'ipad' | 'known' | 'neutral'; model: string
  frameKey: IphoneFrameKey | null
  /** Image bounds and transparent screen bounds relative to the measured body box. */
  imageBox: RelativeBox | null; screenBox: RelativeBox | null
  /** App-reported screen proportions, artwork screen proportions when known, and the body proportions to draw. */
  reportedScreenAspectRatio: number; screenAspectRatio: number; aspectRatio: number
  widthMm: number; heightMm: number; radiusMm: number
  widthPx: number; heightPx: number; radiusPx: number
  /** Coordinates as viewed from the PC looking at the front of the phone, in portrait. */
  lens: LensPosition | null
}

export function screenSize(screen: Pick<Screen, 'width' | 'height'> = window.screen, pixelRatio = window.devicePixelRatio): ScreenSize {
  return { width: Math.min(screen.width, screen.height), height: Math.max(screen.width, screen.height), pixelRatio }
}

export type Viewport = { width: number; height: number; fullscreen?: boolean }

export function fits(outline: PairingOutline, viewport: Viewport): boolean {
  return outline.widthPx <= viewport.width && outline.heightPx <= viewport.height
}

/** Clip the bottom only. The lens stays at its measured offset from the top. */
export function outlinePlacement(outline: PairingOutline, viewport: Viewport) {
  const visibleHeight = Math.max(0, Math.min(outline.heightPx, viewport.height))
  const top = Math.max(0, (viewport.height - outline.heightPx) / 2)
  const lens = outline.lens
  const fitsHere = fits(outline, viewport)
  return {
    fits: fitsHere, visibleHeight, top,
    lensVisible: !lens || lens.y * outline.heightPx <= visibleHeight,
    suggestFullscreen: !fitsHere && !viewport.fullscreen,
  }
}

export function outlineFor(phone: PairingPhone, pxPerMm = 96 / 25.4): PairingOutline {
  const { width, height, pixelRatio, kind, os } = phone
  const iphone = os === 'ios' && phone.model !== 'iPod touch'
  const assumed = iphone && !Object.hasOwn(IPHONES, phone.model)
  const model = assumed ? closestIphone(phone) : phone.model
  const screenRatio = width / height
  const ipad = os === 'ipados'
  const known = os === 'android' ? GALAXY[model] : undefined
  const measured = iphone ? IPHONES[model] : ipad ? IPADS[`${width}x${height}`] : known?.[0]
  // The usual PPI depends on device class. Bound the estimate for scaled CSS screens and unknown browser modes.
  const ppi = kind === 'tablet' ? pixelRatio * 132 : Math.max(235, pixelRatio * 150)
  const estimate = height * pixelRatio * 25.4 / ppi
  const screenHeightMm = kind === 'tablet' ? Math.max(170, Math.min(320, estimate)) : Math.max(118, Math.min(169, estimate))
  const bezel = kind === 'tablet' ? 7 : 2.5
  const [widthMm, heightMm, radiusMm] = measured ?? [screenHeightMm * screenRatio + 2 * bezel, screenHeightMm + 2 * bezel, kind === 'tablet' ? 8 : 10]
  const frameKey = iphone ? iphoneFrameKey(model) ?? fallbackFrame(model) : null
  const frame = frameKey ? IPHONE_FRAMES[frameKey] : null
  const bodyWidth = frame ? frame.body[2] - frame.body[0] : widthMm
  const bodyHeight = frame ? frame.body[3] - frame.body[1] : heightMm
  const aspectRatio = widthMm / heightMm
  const pixels = Number.isFinite(pxPerMm) && pxPerMm > 0 ? pxPerMm : 96 / 25.4
  const imageBox = frame && { left: -frame.body[0] / bodyWidth, top: -frame.body[1] / bodyHeight, width: frame.size[0] / bodyWidth, height: frame.size[1] / bodyHeight }
  const screenBox = frame && {
    left: (frame.screen[0] - frame.body[0]) / bodyWidth, top: (frame.screen[1] - frame.body[1]) / bodyHeight,
    width: (frame.screen[2] - frame.screen[0]) / bodyWidth, height: (frame.screen[3] - frame.screen[1]) / bodyHeight,
  }
  return {
    assumed, shape: frameKey ? 'iphone' : ipad && measured ? 'ipad' : known ? 'known' : 'neutral', model, frameKey, imageBox, screenBox,
    aspectRatio, reportedScreenAspectRatio: screenRatio,
    screenAspectRatio: screenBox ? screenBox.width * bodyWidth / (screenBox.height * bodyHeight) : screenRatio,
    widthMm, heightMm, radiusMm,
    widthPx: widthMm * pixels, heightPx: heightMm * pixels, radiusPx: radiusMm * pixels,
    lens: iphone ? TOP_RIGHT : ipad ? { x: 0.94, y: 0.055 } : known?.[1] ?? null,
  }
}
