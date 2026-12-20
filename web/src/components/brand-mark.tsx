import type { ComponentProps } from 'react'

/** The WorkPass mark (the strokes of public/workpass.svg), drawn in currentColor so it follows the theme. */
export function BrandMark(props: ComponentProps<'svg'>) {
  return (
    <svg viewBox="0 0 64 64" fill="none" stroke="currentColor" strokeWidth={6} strokeLinecap="round" aria-hidden="true" {...props}>
      <path d="M16 18v17a16 16 0 0 0 32 0V18" />
      <path d="M32 18v19" />
    </svg>
  )
}
