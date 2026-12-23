import type { ComponentProps } from 'react'

/**
 * The WorkPass mark (the path of public/workpass.svg), drawn in currentColor so it follows the theme.
 * The view box is cropped to the mark, which is wider than tall (46 × 31): size it by width and let the
 * height follow, for example `w-5 h-auto`.
 */
export function BrandMark(props: ComponentProps<'svg'>) {
  return (
    <svg viewBox="9 16.5 46 31" fill="currentColor" aria-hidden="true" {...props}>
      <path
        fillRule="evenodd"
        d="M10.76 22.14L19.49 44.39A5.46 5.46 0 0 0 28.97 45.86C35.22 38.03 40.33 28.38 40.33 24.08A5.49 5.49 0 0 0 34.7 18.66L29.3 18.66A5.49 5.49 0 0 0 23.67 24.08C23.67 28.38 28.78 38.03 35.03 45.86A5.46 5.46 0 0 0 44.51 44.39L53.24 22.14A2.13 2.13 0 0 0 49.03 20.48L40.33 42.69A0.99 0.99 0 0 1 38.58 43.02C32.95 35.97 28.57 27.86 28.12 23.91A1.58 1.58 0 0 1 29.14 23.27L34.86 23.27A1.58 1.58 0 0 1 35.88 23.91C35.43 27.86 31.05 35.97 25.42 43.02A0.99 0.99 0 0 1 23.67 42.69L14.97 20.48A2.13 2.13 0 0 0 10.76 22.14Z"
      />
    </svg>
  )
}
