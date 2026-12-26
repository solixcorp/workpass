import { readPairingQr } from '../../../../src/mfa/pairing-contract'

/** What the camera found in a QR code, for the pairing the app is waiting on. */
export type Scanned = { kind: 'ours'; qr: string } | { kind: 'stale' } | { kind: 'foreign' }

/** A code of this pairing is taken on; one of another WorkPass pairing is old or not meant for this phone; anything else is not ours. */
export function judgeScan(text: string, id: string): Scanned {
  const found = readPairingQr(text)
  if (!found) return { kind: 'foreign' }
  return found.id === id ? { kind: 'ours', qr: found.qr } : { kind: 'stale' }
}

type Decode = (data: Uint8ClampedArray, width: number, height: number, options?: { inversionAttempts?: 'dontInvert' }) => { data: string } | null

let loading: Promise<Decode> | undefined

/** The decoder comes only when a phone is about to scan: iOS has no BarcodeDetector, and the page loads without it. */
export function loadDecoder(): Promise<Decode> {
  loading ??= import('jsqr').then((module) => module.default as Decode, (error: unknown) => {
    loading = undefined
    throw error
  })
  return loading
}

const LONGEST_SIDE = 640

/** The text of the QR code in this picture of the camera, or null. */
export function readFrame(decode: Decode, video: HTMLVideoElement, canvas: HTMLCanvasElement): string | null {
  const scale = Math.min(1, LONGEST_SIDE / Math.max(video.videoWidth, video.videoHeight, 1))
  const width = Math.max(1, Math.round(video.videoWidth * scale)), height = Math.max(1, Math.round(video.videoHeight * scale))
  if (canvas.width !== width) canvas.width = width
  if (canvas.height !== height) canvas.height = height
  const context = canvas.getContext('2d', { willReadFrequently: true })
  if (!context) return null
  context.drawImage(video, 0, 0, width, height)
  const picture = context.getImageData(0, 0, width, height)
  return decode(picture.data, width, height, { inversionAttempts: 'dontInvert' })?.data ?? null
}
