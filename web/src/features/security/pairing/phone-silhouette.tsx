import { useEffect, useState, type CSSProperties, type ReactNode, type Ref } from 'react'
import type { PairingOutline } from '@/lib/pairing/outline'

const loadedFrames = new Set<string>()

/**
 * The phone's own outline at its real size, filled edge to edge with one colour. A known iPhone takes its shape from
 * the permitted artwork (web/public/phone-frames/): its opaque bezel and its transparent screen together, as a mask,
 * so nothing of the picture itself is drawn over the colour the camera reads. Only the one image is loaded, when it
 * is needed. Any other phone or tablet is a plain rounded body.
 */
export function PhoneSilhouette({ outline, fieldRef, colour, fadeMs = 0, children }: {
  outline: PairingOutline
  /** The element whose background is the colour the camera sees. */
  fieldRef?: Ref<HTMLDivElement>
  colour: string
  /** The cross-fade into `colour`, as the player's frame gives it. */
  fadeMs?: number
  /** Placed over the field. Only while nothing is being read. */
  children?: ReactNode
}) {
  const src = outline.frameKey ? `/phone-frames/${outline.frameKey}.png` : null
  const [, setLoaded] = useState(0)
  useEffect(() => {
    if (!src || loadedFrames.has(src)) return
    let live = true
    const image = new Image()
    image.onload = () => {
      loadedFrames.add(src)
      if (live) setLoaded((count) => count + 1)
    }
    image.src = src
    return () => { live = false }
  }, [src])

  const width = outline.widthPx, height = outline.heightPx
  const { imageBox: image, screenBox: screen } = outline
  const masked = src && image && screen && loadedFrames.has(src)
  // The screen as a rounded rectangle a pixel larger on each side than the artwork's clear area, so no seam shows
  // under the bezel and nothing sticks out past the rounded body.
  const screenW = screen ? screen.width * width + 2 : 0, screenH = screen ? screen.height * height + 2 : 0
  const inset = screen ? Math.min(screen.left * width, screen.top * height) : 0
  const round = Math.max(0, outline.radiusPx - inset)
  const screenMask = screen && `url("data:image/svg+xml,${encodeURIComponent(`<svg xmlns='http://www.w3.org/2000/svg' width='${screenW}' height='${screenH}'><rect width='${screenW}' height='${screenH}' rx='${round}'/></svg>`)}")`
  const screenSize = `${screenW}px ${screenH}px`
  const screenAt = screen && `${screen.left * width - 1}px ${screen.top * height - 1}px`
  const shape: CSSProperties = masked ? {
    maskImage: `url("${src}"), ${screenMask}`,
    WebkitMaskImage: `url("${src}"), ${screenMask}`,
    maskSize: `${image.width * width}px ${image.height * height}px, ${screenSize}`,
    WebkitMaskSize: `${image.width * width}px ${image.height * height}px, ${screenSize}`,
    maskPosition: `${image.left * width}px ${image.top * height}px, ${screenAt}`,
    WebkitMaskPosition: `${image.left * width}px ${image.top * height}px, ${screenAt}`,
    maskRepeat: 'no-repeat',
    WebkitMaskRepeat: 'no-repeat',
  } : { borderRadius: outline.radiusPx }

  return (
    // A still, soft light around the body, the same through every colour: it never changes, so it never flashes.
    <div className="pairing-silhouette relative shrink-0" style={{ width, height }}>
      <div
        ref={fieldRef}
        data-slot="pairing-field"
        className="absolute inset-0"
        style={{ ...shape, backgroundColor: colour, transition: fadeMs ? `background-color ${fadeMs}ms linear` : undefined }}
      />
      {children}
    </div>
  )
}
