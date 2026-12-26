import { ALIGNMENT_COLOUR, type ColourSample, type Rgb } from './colours'

export type CameraFacing = 'environment' | 'user'
export type CameraFailure = 'denied' | 'no_camera' | 'busy' | 'hidden' | 'aborted' | 'changed' | 'interrupted' | 'unsupported' | 'unavailable'
export type CameraSample = ColourSample & { alignmentCoverage: number; grid?: Rgb[] }
export type CameraResult = { ok: true; facing: CameraFacing; stop(): void } | { ok: false; reason: CameraFailure }

export function cameraFailure(error: unknown): CameraFailure {
  switch ((error as DOMException | null)?.name) {
    case 'NotAllowedError': case 'SecurityError': return 'denied'
    case 'NotFoundError': case 'OverconstrainedError': return 'no_camera'
    case 'NotReadableError': case 'AbortError': return 'busy'
    default: return 'unavailable'
  }
}

/** Prefer the main labelled rear camera where the OS exposes the physical lenses separately. */
export function mainRearCamera(devices: readonly Pick<MediaDeviceInfo, 'kind' | 'label' | 'deviceId'>[]): string | undefined {
  const back = /\b(back|rear|environment|world|arriere|trasera|traseira|posteriore|achterzijde)\b|ruckkamera|ruckseite|achtercamera|후면|뒷면|背面|後面|后置|後置|リア|задн|основн|خلفية|arka kamera|กล้องหลัง|camera sau/i
  const other = /ultra|tele|macro|dual|triple|tripla|double|dopp|dreifach|virtual|0[.,]5|듀얼|트리플|울트라|초광각|망원|デュアル|トリプル|望遠|超広|超广|超廣|雙|双|三摄|三鏡|长焦|長焦|двойн|тройн|сверх|теле|مزدوج|ثلاثي|فائقة/i
  const rear = devices.filter(({ kind, label, deviceId }) => {
    const name = label.normalize('NFD').replace(/[\u0300-\u036f]/g, '').normalize('NFC')
    return kind === 'videoinput' && deviceId && back.test(name) && !other.test(name)
  })
  return (rear.find(({ label }) => /\b(main|wide|1x)\b|기본|광각/i.test(label)) ?? rear[0])?.deviceId
}

const ALIGNMENT_CHROMA = (ALIGNMENT_COLOUR[1] - Math.max(ALIGNMENT_COLOUR[0], ALIGNMENT_COLOUR[2])) /
  (ALIGNMENT_COLOUR[0] + ALIGNMENT_COLOUR[1] + ALIGNMENT_COLOUR[2])

/** Trim the very darkest and brightest pixels. Banding and case shadows cannot dominate the colour mean. */
export function averageCameraPixels(data: Uint8ClampedArray): Omit<CameraSample, 'at'> {
  const pixels: Array<{ rgb: Rgb; light: number }> = []
  let alignment = 0
  for (let index = 0; index + 3 < data.length; index += 4) {
    const rgb: Rgb = [data[index]!, data[index + 1]!, data[index + 2]!]
    const light = rgb[0] + rgb[1] + rgb[2]
    if (light < 35 || data[index + 3] === 0) continue
    const green = (rgb[1] - Math.max(rgb[0], rgb[2])) / light
    if (green >= ALIGNMENT_CHROMA * 0.36) alignment++
    pixels.push({ rgb, light })
  }
  pixels.sort((a, b) => a.light - b.light)
  const trim = Math.floor(pixels.length * 0.15)
  const middle = pixels.slice(trim, pixels.length - trim)
  const total = [0, 0, 0]
  for (const { rgb } of middle) {
    total[0]! += rgb[0]
    total[1]! += rgb[1]
    total[2]! += rgb[2]
  }
  return {
    rgb: [total[0]! / (middle.length || 1), total[1]! / (middle.length || 1), total[2]! / (middle.length || 1)],
    alignmentCoverage: alignment / (data.length / 4 || 1),
  }
}

/** Diagnostic tile averages for checking shadows across the 16 by 16 crop. */
function tileMeans(data: Uint8ClampedArray): Rgb[] {
  return Array.from({ length: 16 }, (_, tile) => {
    const start = Math.floor(tile / 4) * 256 + (tile % 4) * 16
    let r = 0, g = 0, b = 0
    for (let y = 0; y < 4; y++) for (let x = 0; x < 4; x++) {
      const i = start + y * 64 + x * 4
      r += data[i]!; g += data[i + 1]!; b += data[i + 2]!
    }
    return [Math.round(r / 16), Math.round(g / 16), Math.round(b / 16)]
  })
}

/** The green alignment field should cover the centre for several successive camera frames. */
export function createAlignmentDetector(): { sample(sample: CameraSample): boolean; reset(): void } {
  let since: number | null = null
  let last = -Infinity
  return {
    sample({ at, alignmentCoverage }) {
      if (alignmentCoverage < 0.55 || at - last > 240) since = null
      last = at
      if (alignmentCoverage < 0.55) return false
      since ??= at
      return at - since >= 400
    },
    reset() { since = null; last = -Infinity },
  }
}

export type CameraOptions = {
  facing?: CameraFacing
  /** A muted inline video element may be supplied for an optional preview. */
  video?: HTMLVideoElement
  signal?: AbortSignal
  sample?(sample: CameraSample): void
  /** Scanning a QR code instead of reading colours: each new picture goes here whole, and nothing is sampled. */
  frame?(video: HTMLVideoElement, at: number): void
  /** The picture to ask for; the colour reading needs only a small one. */
  size?: { width: number; height: number }
  stopped?(reason: CameraFailure): void
  diagnostics?(info: { stage: 'open' | 'applied' | 'rejected' | 'unsupported'; track: MediaStreamTrack; requested?: MediaTrackConstraints }): void
}

/** WebKit maps manual to AVCaptureWhiteBalanceModeLocked. Leave exposure automatic. */
export async function lockWhiteBalance(track: MediaStreamTrack, report?: CameraOptions['diagnostics']) {
  let requested: MediaTrackConstraints | undefined
  try {
    const modes = (track.getCapabilities?.() as { whiteBalanceMode?: string[] } | undefined)?.whiteBalanceMode
    if (!modes?.includes('manual') || !track.applyConstraints) {
      report?.({ stage: 'unsupported', track })
      return
    }
    // Chromium rejects mixing image controls with size or frame-rate constraints.
    const lock: MediaTrackConstraintSet & { whiteBalanceMode: string } = { whiteBalanceMode: 'manual' }
    requested = { advanced: [lock] }
    await track.applyConstraints(requested)
    report?.({ stage: 'applied', track, requested })
  } catch {
    report?.({ stage: 'rejected', track, requested })
  }
}

/** Call from a tap in the installed app. A new track always starts a new camera run. */
export async function startCamera({ facing = 'environment', video = document.createElement('video'), signal, sample, frame: scan, size: wanted = { width: 320, height: 240 }, stopped, diagnostics }: CameraOptions): Promise<CameraResult> {
  const media = navigator.mediaDevices
  if (!media?.getUserMedia) return { ok: false, reason: 'unsupported' }
  if (signal?.aborted) return { ok: false, reason: 'aborted' }
  if (document.hidden) return { ok: false, reason: 'hidden' }
  let stream: MediaStream | null = null
  let track: MediaStreamTrack | undefined
  let active = true
  let interruption: CameraFailure | undefined
  let frame: number | undefined
  let animation: number | undefined
  let lastTime = -1
  let dimensions = ''

  function stop(reason?: CameraFailure) {
    if (!active) return
    active = false
    interruption = reason
    document.removeEventListener('visibilitychange', visibility)
    window.removeEventListener('pagehide', pageHide)
    signal?.removeEventListener('abort', aborted)
    video.removeEventListener('error', interrupted)
    track?.removeEventListener('ended', interrupted)
    track?.removeEventListener('mute', interrupted)
    stream?.getTracks().forEach((held) => held.stop())
    if (frame !== undefined) video.cancelVideoFrameCallback(frame)
    if (animation !== undefined) cancelAnimationFrame(animation)
    video.pause()
    video.srcObject = null
    if (reason) stopped?.(reason)
  }

  const visibility = () => { if (document.hidden) stop('hidden') }
  const pageHide = () => stop('hidden')
  const aborted = () => stop('aborted')
  const interrupted = () => stop('interrupted')
  document.addEventListener('visibilitychange', visibility)
  window.addEventListener('pagehide', pageHide)
  signal?.addEventListener('abort', aborted, { once: true })

  const chooseRear = async () => mainRearCamera(await media.enumerateDevices().catch(() => []))
  const acquire = (deviceId?: string) => media.getUserMedia({
    audio: false,
    video: { ...(deviceId ? { deviceId: { exact: deviceId } } : { facingMode: { exact: facing } }),
      width: { ideal: wanted.width }, height: { ideal: wanted.height }, frameRate: { ideal: 24, max: 30 } },
  })

  try {
    const preferred = facing === 'environment' ? await chooseRear() : undefined
    if (!active) return { ok: false, reason: interruption ?? 'aborted' }
    stream = await (preferred ? acquire(preferred).catch((error: unknown) => {
      if (cameraFailure(error) !== 'no_camera') throw error
      return acquire()
    }) : acquire())
    if (active && facing === 'environment' && !preferred) {
      const main = await chooseRear()
      if (active && main && stream.getVideoTracks()[0]?.getSettings().deviceId !== main) {
        stream.getTracks().forEach((held) => held.stop())
        stream = await acquire(main).catch((error: unknown) => {
          if (cameraFailure(error) !== 'no_camera') throw error
          return acquire()
        })
      }
    }
    if (!active) {
      stream.getTracks().forEach((held) => held.stop())
      return { ok: false, reason: interruption ?? 'aborted' }
    }
    track = stream.getVideoTracks()[0]
    if (!track) { stop(); return { ok: false, reason: 'no_camera' } }
    const selected = track
    const settings = selected.getSettings()
    const facingUsed = settings.facingMode === 'user' || settings.facingMode === 'environment' ? settings.facingMode : facing
    if (facingUsed !== facing) { stop(); return { ok: false, reason: 'no_camera' } }
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 16
    const context = canvas.getContext('2d', { willReadFrequently: true })
    if (!context) { stop(); return { ok: false, reason: 'unsupported' } }
    video.muted = true
    video.playsInline = true
    video.srcObject = stream
    video.addEventListener('error', interrupted)
    selected.addEventListener('ended', interrupted)
    await video.play()
    if (!active) return { ok: false, reason: interruption ?? 'aborted' }
    selected.addEventListener('mute', interrupted)
    diagnostics?.({ stage: 'open', track: selected })
    const placement = createAlignmentDetector()
    let triedLock = false

    function schedule() {
      if (!active) return
      if (typeof video.requestVideoFrameCallback === 'function') frame = video.requestVideoFrameCallback(tick)
      else animation = requestAnimationFrame(tick)
    }

    function tick(at: number) {
      if (!active || !context) return
      const current = selected.getSettings()
      if (video.srcObject !== stream || stream?.getVideoTracks()[0] !== selected ||
        current.deviceId !== settings.deviceId || current.facingMode !== settings.facingMode ||
        (current as MediaTrackSettings & { zoom?: number }).zoom !== (settings as MediaTrackSettings & { zoom?: number }).zoom) { stop('changed'); return }
      if (video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA && video.currentTime !== lastTime) {
        const size = `${video.videoWidth}x${video.videoHeight}`
        if (dimensions && dimensions !== size) { stop('changed'); return }
        dimensions = size
        lastTime = video.currentTime
        if (scan) {
          try { scan(video, at) } catch { stop('interrupted'); return }
          schedule()
          return
        }
        const width = video.videoWidth * 0.45, height = video.videoHeight * 0.45
        try {
          context.drawImage(video, (video.videoWidth - width) / 2, (video.videoHeight - height) / 2, width, height, 0, 0, 16, 16)
          const pixels = context.getImageData(0, 0, 16, 16).data
          const reading = { at, ...averageCameraPixels(pixels) }
          if (diagnostics) reading.grid = tileMeans(pixels)
          if (!triedLock && placement.sample(reading)) {
            triedLock = true
            void lockWhiteBalance(selected, diagnostics)
          }
          sample?.(reading)
        } catch { stop('interrupted'); return }
      }
      schedule()
    }

    schedule()
    return { ok: true, facing: facingUsed, stop }
  } catch (error) {
    stop()
    return { ok: false, reason: interruption ?? cameraFailure(error) }
  }
}
