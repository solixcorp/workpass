import { Building2Icon } from 'lucide-react'
import { useState } from 'react'
import { cn } from 'cn'

const SIZES = {
  /** On top of the sign-in card. */
  lg: { image: 'h-13 max-w-[min(100%,240px)] dark:p-1.5', tile: 'size-13 rounded-lg [&_svg]:size-6!' },
  /** The preview in the settings. */
  sm: { image: 'h-10 max-w-40 dark:p-1', tile: 'size-10 rounded-md [&_svg]:size-5!' },
}

/**
 * The organization's logo, whole and in its own proportions: a square one and a wide wordmark share one
 * height, and a very wide one is scaled down inside the width limit. Without a logo, or when it cannot be
 * loaded, a neutral tile with a building stands in. The name is always written next to it, so the image
 * itself is decorative.
 */
export function OrganizationLogo({ src, size = 'lg' }: { src: string | null; size?: keyof typeof SIZES }) {
  const [failed, setFailed] = useState<string | null>(null)
  if (src && src !== failed) {
    return (
      <img
        src={src}
        alt=""
        onError={() => setFailed(src)}
        // Logos are drawn for light pages; in the dark theme a white plate keeps a dark one readable.
        className={cn('w-auto object-contain dark:rounded-sm dark:bg-white', SIZES[size].image)}
      />
    )
  }
  return (
    <span aria-hidden="true" className={cn('grid shrink-0 place-items-center bg-surface-2 text-ink', SIZES[size].tile)}>
      <Building2Icon />
    </span>
  )
}
