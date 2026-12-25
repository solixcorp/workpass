import { useEffect, useState, type CSSProperties, type ReactNode, type Ref } from 'react'
import type { PairingOutline } from '@/lib/pairing/outline'
import { frameArt } from './frame-art'

type Loaded = { image: HTMLImageElement; screen: string }
const loaded = new Map<string, Loaded>()

/**
 * The artwork's clear screen as a mask: every pixel that is not opaque and not outside the body (reached from the
 * picture's edge), grown two pixels under the bezel so no seam shows. The notch or Dynamic Island stays out of it.
 * Worked out once per picture, at a reduced size.
 */
function screenMask(image: HTMLImageElement): string {
  const scale = Math.min(1, 640 / image.naturalHeight)
  const w = Math.round(image.naturalWidth * scale), h = Math.round(image.naturalHeight * scale)
  const canvas = document.createElement('canvas')
  canvas.width = w
  canvas.height = h
  const context = canvas.getContext('2d', { willReadFrequently: true })!
  context.drawImage(image, 0, 0, w, h)
  const pixels = context.getImageData(0, 0, w, h)
  const alpha = (index: number) => pixels.data[index * 4 + 3]!
  const outside = new Uint8Array(w * h)
  const stack: number[] = []
  for (let x = 0; x < w; x++) stack.push(x, (h - 1) * w + x)
  for (let y = 0; y < h; y++) stack.push(y * w, y * w + w - 1)
  while (stack.length) {
    const index = stack.pop()!
    if (outside[index] || alpha(index) >= 250) continue
    outside[index] = 1
    const x = index % w
    if (x > 0) stack.push(index - 1)
    if (x < w - 1) stack.push(index + 1)
    if (index >= w) stack.push(index - w)
    if (index < w * (h - 1)) stack.push(index + w)
  }
  let hole = new Uint8Array(w * h)
  for (let index = 0; index < w * h; index++) hole[index] = !outside[index] && alpha(index) < 250 ? 1 : 0
  for (let pass = 0; pass < 2; pass++) {
    const grown = hole.slice()
    for (let index = 0; index < w * h; index++) {
      if (hole[index] || outside[index]) continue
      const x = index % w
      if ((x > 0 && hole[index - 1]) || (x < w - 1 && hole[index + 1]) || hole[index - w] || hole[index + w]) grown[index] = 1
    }
    hole = grown
  }
  for (let index = 0; index < w * h; index++) {
    pixels.data[index * 4] = pixels.data[index * 4 + 1] = pixels.data[index * 4 + 2] = 0
    pixels.data[index * 4 + 3] = hole[index] ? 255 : 0
  }
  context.putImageData(pixels, 0, 0)
  return canvas.toDataURL('image/png')
}

/**
 * The phone at its real size, the colour the camera reads filling it. A known iPhone is drawn with its permitted
 * artwork (web/public/phone-frames/), bezel, buttons and notch over the colour in its screen, as frame-art.ts says for
 * that model; only the one picture is loaded, when needed. `covered`: the colour fills the whole body, the artwork only
 * shaping it. Any other phone or tablet is a plain rounded body.
 */
export function PhoneSilhouette({ outline, fieldRef, colour, fadeMs = 0, covered, children }: {
  outline: PairingOutline
  /** The element whose background is the colour the camera sees. */
  fieldRef?: Ref<HTMLDivElement>
  colour: string
  /** The cross-fade into `colour`, as the player's frame gives it. */
  fadeMs?: number
  /** From `ready` on, for a model whose bezel comes near the lens. */
  covered: boolean
  /** Placed over the field. Only while nothing is being read. */
  children?: ReactNode
}) {
  const src = outline.frameKey ? `/phone-frames/${outline.frameKey}.png` : null
  const [, setCount] = useState(0)
  useEffect(() => {
    if (!src || loaded.has(src)) return
    let live = true
    const image = new Image()
    image.onload = () => {
      try { loaded.set(src, { image, screen: screenMask(image) }) } catch { return }
      if (live) setCount((count) => count + 1)
    }
    image.src = src
    return () => { live = false }
  }, [src])

  const width = outline.widthPx, height = outline.heightPx
  const box = outline.imageBox
  const held = src && box ? loaded.get(src) : undefined
  const art = held && outline.frameKey ? frameArt(outline.frameKey) : null
  const drawn = art === 'art' || (art === 'cover' && !covered)
  const imageSize = box && `${box.width * width}px ${box.height * height}px`
  const imageAt = box && `${box.left * width}px ${box.top * height}px`
  const mask = (image: string): CSSProperties => ({
    maskImage: image, WebkitMaskImage: image, maskSize: imageSize!, WebkitMaskSize: imageSize!,
    maskPosition: imageAt!, WebkitMaskPosition: imageAt!, maskRepeat: 'no-repeat', WebkitMaskRepeat: 'no-repeat',
  })
  // Drawn: the colour only in the clear screen. Otherwise the whole body, the picture's own silhouette.
  const shape: CSSProperties = held && src ? mask(drawn ? `url("${held.screen}")` : `url("${src}"), url("${held.screen}")`) : { borderRadius: outline.radiusPx }

  return (
    // A still, soft light around the body, the same through every colour: it never changes, so it never flashes.
    <div className="pairing-silhouette relative shrink-0" style={{ width, height }}>
      <div
        ref={fieldRef}
        data-slot="pairing-field"
        className="absolute inset-0"
        style={{ ...shape, backgroundColor: colour, transition: fadeMs ? `background-color ${fadeMs}ms linear` : undefined }}
      />
      {drawn && box ? (
        <img
          src={src!} alt="" aria-hidden="true" draggable={false}
          className="pointer-events-none absolute max-w-none select-none"
          style={{ left: box.left * width, top: box.top * height, width: box.width * width, height: box.height * height }}
        />
      ) : null}
      {children}
    </div>
  )
}
