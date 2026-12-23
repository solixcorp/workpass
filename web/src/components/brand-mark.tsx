import type { ComponentProps } from 'react'

/** The WorkPass mark: six squares on a 4 × 4 grid (as in public/workpass.svg), in currentColor so it follows the theme. */
export function BrandMark(props: ComponentProps<'svg'>) {
  return (
    <svg viewBox="0 0 4 4" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M1 0h1v2H0V1h1zM2 2h2v1H3v1H2z" />
    </svg>
  )
}
