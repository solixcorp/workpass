import { useEffect, useState } from 'react'
import { MACS } from '../../../../src/users/device-model'

export type DisplaySample = {
  width: number; height: number; availWidth: number
  innerWidth: number; innerHeight: number; outerWidth: number; outerHeight: number
  devicePixelRatio: number; platform: string; safari: boolean; fullscreen: boolean
  left?: number; top?: number
}
export type Display = { pxPerMm: number; source: 'measured' | 'known' | 'guess' }

// Apple Technical Specifications: native horizontal pixels and pixels per inch.
const PANELS: Record<string, readonly [number, number]> = {
  'MacBook Air 13': [2560, 224], 'MacBook Air 15': [2880, 224],
  'MacBook Pro 14': [3024, 254], 'MacBook Pro 16': [3456, 254],
  'MacBook Neo': [2408, 219], 'iMac 24': [4480, 218],
}
const mac = (s: DisplaySample) => /mac/i.test(s.platform)
const bounded = (value: number, low: number, high: number) => Math.max(low, Math.min(high, value))
const dimensions = (s: DisplaySample) => `${Math.min(s.width, s.height)}x${Math.max(s.width, s.height)}`

function panel(s: DisplaySample) {
  if (!mac(s)) return
  const size = dimensions(s)
  const match = MACS.find(([, sizes]) => sizes.includes(size))
  if (match) return PANELS[match[0]]
  if (['800x1280', '900x1440', '1050x1680', '640x1024'].includes(size)) return [2560, 227] as const
  if (['720x1152', '840x1344', '960x1536', '1120x1792', '1280x2048'].includes(size)) return [3072, 226] as const
  if (['1200x1920', '1800x2880'].includes(size)) return [2880, 220] as const
  if (size === '1440x2560') return [5120, 218] as const
}

// Safari keeps DPR at the backing scale. Only trust window ratios near a page zoom step.
// A sidebar narrows the viewport too, so check that the height leaves room for browser controls.
function windowZoom(s: DisplaySample): number {
  const outer = s.fullscreen ? s.width : s.outerWidth
  const ratio = outer / s.innerWidth
  const steps = s.safari ? [0.5, 0.67, 0.75, 0.8, 0.85, 0.9, 1, 1.1, 1.15, 1.25, 1.5, 1.75, 2, 2.5, 3]
    : [0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4, 5]
  const step = steps.find(z => Math.abs(z - ratio) < 0.015 * z)
  if (!step || !s.innerWidth || !s.innerHeight) return 1
  const chrome = (s.fullscreen ? s.height : s.outerHeight) - step * s.innerHeight
  if (chrome < -4 || chrome > (s.fullscreen ? 4 : 170)) return 1
  return step
}

// Chromium keeps screen.width in desktop units. DPR includes both OS scaling and page zoom.
function backingScale(s: DisplaySample): number {
  if (s.safari) return s.devicePixelRatio
  if (mac(s)) {
    if (panel(s) && dimensions(s) !== '1440x2560') return 2
    return s.devicePixelRatio / windowZoom(s) >= 1.75 ? 2 : 1
  }
  // Windows also exposes fractional desktop scaling. Estimate it from the unzoomed window.
  return Math.max(1, Math.round(s.devicePixelRatio / windowZoom(s) * 4) / 4)
}

export function zoomFor(s: DisplaySample): number {
  const factor = s.safari ? windowZoom(s) : s.devicePixelRatio / backingScale(s)
  return Number.isFinite(factor) && factor > 0 ? bounded(factor, 0.25, 5) : 1
}

export function screenSignature(s: DisplaySample): string {
  return `workpass.pairing-mm:${s.platform}:${s.width}x${s.height}:${s.left ?? 0},${s.top ?? 0}`
}

/** CSS pixels per mm at 100% page zoom. */
export function calibrationFor(s: DisplaySample, pxPerMm: number): number {
  return bounded(Number.isFinite(pxPerMm) && pxPerMm > 0 ? pxPerMm * zoomFor(s) : 96 / 25.4, 1.5, 10)
}

export function displayFor(s: DisplaySample, measured?: number): Display {
  const zoom = zoomFor(s)
  if (measured && Number.isFinite(measured) && measured > 0) return { source: 'measured', pxPerMm: bounded(measured, 1.5, 10) / zoom }
  const known = panel(s)
  const width = Math.max(s.width, s.height)
  if (known) return { source: 'known', pxPerMm: width * known[1] / (known[0] * 25.4 * zoom) }
  const height = Math.min(s.width, s.height)
  const size = dimensions(s)
  if (size === '1440x2560') return { source: 'known', pxPerMm: width / (27 * 25.4 * 16 / Math.hypot(16, 9) * zoom) }
  const laptop = width < 1600 || (width <= 1920 && (width / height < 1.7 || backingScale(s) >= 1.5))
  const diagonal = laptop ? (width / height < 1.7 ? 14 : 15.6)
    : width / height > 2.1 ? 34 : width <= 2048 ? 24 : width >= 3840 ? 32 : 27
  const density = Math.hypot(width, height) / (diagonal * 25.4)
  return { source: 'guess', pxPerMm: (Number.isFinite(density) && density > 0 ? bounded(density, 2.5, 7) : 96 / 25.4) / zoom }
}

export function readDisplay(): DisplaySample {
  const { screen, innerWidth, innerHeight, outerWidth, outerHeight, devicePixelRatio } = window
  const { width, height, availWidth } = screen
  const origin = screen as Screen & { availLeft?: number; availTop?: number }
  return {
    width, height, availWidth, innerWidth, innerHeight, outerWidth, outerHeight, devicePixelRatio,
    left: origin.availLeft, top: origin.availTop, platform: navigator.platform,
    safari: /Version\/.*Safari\//.test(navigator.userAgent) && !/Chrome\//.test(navigator.userAgent),
    fullscreen: document.fullscreenElement !== null,
  }
}

export function useDisplay() {
  const [sample, setSample] = useState(readDisplay)
  const [matches, setMatches] = useState(() => new Map<string, number>())
  useEffect(() => {
    const update = () => {
      const next = readDisplay()
      setSample(previous => (Object.keys(next) as (keyof DisplaySample)[]).every(key => previous[key] === next[key]) ? previous : next)
    }
    window.addEventListener('resize', update)
    document.addEventListener('fullscreenchange', update)
    // Moving a window between screens at the same pixel ratio can be silent.
    const timer = window.setInterval(update, 500)
    return () => {
      window.removeEventListener('resize', update)
      document.removeEventListener('fullscreenchange', update)
      window.clearInterval(timer)
    }
  }, [])
  const key = screenSignature(sample)
  let measured = matches.get(key)
  if (measured === undefined) {
    try { measured = Number(localStorage.getItem(key)) } catch { /* Storage is optional. */ }
  }
  function measure(pxPerMm: number) {
    const value = calibrationFor(sample, pxPerMm)
    setMatches(previous => new Map(previous).set(key, value))
    try { localStorage.setItem(key, String(value)) } catch { /* This window keeps the match. */ }
  }
  return { ...displayFor(sample, measured), measure, sample, zoom: zoomFor(sample) }
}
