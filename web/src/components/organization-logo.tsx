import { Building2Icon } from 'lucide-react'
import { useState } from 'react'
import { cn } from 'cn'

/**
 * The organization's logo, whole and in its own proportions: a square one and a wide wordmark share one
 * height, and a very wide one is scaled down inside the width limit. Without a logo, or when it cannot be
 * loaded, a neutral tile with a building stands in. The name is always written near it, so the image
 * itself is decorative.
 */
export function OrganizationLogo({ src, size = 'lg' }: { src: string | null; size?: 'lg' | 'sm' }) {
  const [failed, setFailed] = useState<string | null>(null)
  const shown = src && src !== failed ? src : null

  // On the sign-in card: a 56px tile next to the application's icon. A wide wordmark widens the tile.
  if (size === 'lg') {
    return (
      <span
        aria-hidden="true"
        className={cn(
          'inline-grid h-14 max-w-[132px] min-w-14 place-items-center rounded-[14px] border px-2 text-ink',
          // Logos are drawn for light pages; in the dark theme a white plate keeps a dark one readable.
          shown && 'dark:border-transparent dark:bg-white',
        )}
      >
        {shown ? (
          <img src={shown} alt="" onError={() => setFailed(shown)} className="h-10 w-auto max-w-full object-contain" />
        ) : (
          <Building2Icon className="size-6.5" strokeWidth={1.7} />
        )}
      </span>
    )
  }

  // The preview in the settings.
  return shown ? (
    <img
      src={shown}
      alt=""
      onError={() => setFailed(shown)}
      className="h-10 w-auto max-w-40 object-contain dark:rounded-sm dark:bg-white dark:p-1"
    />
  ) : (
    <span aria-hidden="true" className="grid size-10 shrink-0 place-items-center rounded-md bg-surface-2 text-ink">
      <Building2Icon className="size-5" />
    </span>
  )
}
