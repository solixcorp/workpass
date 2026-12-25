import type { PairingPhone, ScreenSize } from '../../../../src/mfa/pairing-contract'
import { IPHONE_FRAMES, iphoneFrameKey, type IphoneFrameKey } from './iphone-frames'

type Body = readonly [widthMm: number, heightMm: number, radiusMm: number]
export type LensPosition = { x: number; y: number }
type RelativeBox = { left: number; top: number; width: number; height: number }
const TOP_RIGHT: LensPosition = { x: 0.88, y: 0.075 }
const SCALE_KEY = 'workpass.pairing-outline-scale'
const CSS_PIXELS_PER_MM = 96 / 25.4

/** Exterior measurements, in millimetres, when the existing model hints identify a fit. */
const IPHONES: Readonly<Record<string, Body>> = {
  '320x568@2': [58.6, 123.8, 8], '375x667@2': [67.3, 138.4, 9], '414x736@3': [78.1, 158.4, 10],
  '375x812@3': [69, 141, 10], '414x896@2': [75.7, 150.9, 11], '414x896@3': [77.4, 157.9, 11],
  '390x844@3': [71.5, 146.7, 11], '428x926@3': [78.1, 160.8, 11], '393x852@3': [71.6, 147.6, 11],
  '430x932@3': [77.8, 160.9, 12], '402x874@3': [72, 149.6, 11], '420x912@3': [74.7, 156.2, 12],
  '440x956@3': [77.6, 163, 12],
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

function clampScale(scale: number): number {
  return Number.isFinite(scale) ? Math.max(0.5, Math.min(2.5, scale)) : 1
}

export function outlineFor(phone: PairingPhone, scale = 1, chosenIphone?: string): PairingOutline {
  const { width, height, pixelRatio, kind, os } = phone
  const model = os === 'ios' && chosenIphone ? chosenIphone : phone.model
  const screenRatio = width / height
  const iphone = os === 'ios' && model !== 'iPod touch'
  const ipad = os === 'ipados'
  const known = os === 'android' ? GALAXY[model] : undefined
  const measured = iphone ? IPHONES[`${width}x${height}@${pixelRatio}`] : ipad ? IPADS[`${width}x${height}`] : known?.[0]
  // The usual PPI depends on device class. Bound the estimate for scaled CSS screens and unknown browser modes.
  const ppi = kind === 'tablet' ? pixelRatio * 132 : Math.max(235, pixelRatio * 150)
  const estimate = height * pixelRatio * 25.4 / ppi
  const screenHeightMm = kind === 'tablet' ? Math.max(170, Math.min(320, estimate)) : Math.max(118, Math.min(169, estimate))
  const bezel = kind === 'tablet' ? 7 : 2.5
  const [widthMm, estimatedHeightMm, radiusMm] = measured ?? [screenHeightMm * screenRatio + 2 * bezel, screenHeightMm + 2 * bezel, kind === 'tablet' ? 8 : 10]
  const frameKey = iphone ? iphoneFrameKey(model) : null
  const frame = frameKey ? IPHONE_FRAMES[frameKey] : null
  const bodyWidth = frame ? frame.body[2] - frame.body[0] : widthMm
  const bodyHeight = frame ? frame.body[3] - frame.body[1] : estimatedHeightMm
  const aspectRatio = bodyWidth / bodyHeight
  const heightMm = widthMm / aspectRatio
  const pixels = clampScale(scale) * CSS_PIXELS_PER_MM
  const imageBox = frame && { left: -frame.body[0] / bodyWidth, top: -frame.body[1] / bodyHeight, width: frame.size[0] / bodyWidth, height: frame.size[1] / bodyHeight }
  const screenBox = frame && {
    left: (frame.screen[0] - frame.body[0]) / bodyWidth, top: (frame.screen[1] - frame.body[1]) / bodyHeight,
    width: (frame.screen[2] - frame.screen[0]) / bodyWidth, height: (frame.screen[3] - frame.screen[1]) / bodyHeight,
  }
  return {
    shape: frameKey ? 'iphone' : ipad && measured ? 'ipad' : known ? 'known' : 'neutral', model, frameKey, imageBox, screenBox,
    aspectRatio, reportedScreenAspectRatio: screenRatio,
    screenAspectRatio: screenBox ? screenBox.width * bodyWidth / (screenBox.height * bodyHeight) : screenRatio,
    widthMm, heightMm, radiusMm,
    widthPx: widthMm * pixels, heightPx: heightMm * pixels, radiusPx: radiusMm * pixels,
    lens: iphone ? TOP_RIGHT : ipad ? { x: 0.94, y: 0.055 } : known?.[1] ?? null,
  }
}

export function readOutlineScale(): number {
  try { return clampScale(Number(localStorage.getItem(SCALE_KEY) ?? 1)) } catch { return 1 }
}

export function saveOutlineScale(scale: number): number {
  const value = clampScale(scale)
  try { localStorage.setItem(SCALE_KEY, String(value)) } catch { /* Keep the in-memory value when storage is unavailable. */ }
  return value
}
