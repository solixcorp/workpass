import type { ComponentProps } from 'react'

/**
 * The WorkPass mark: a work pass (an ID badge) with its lanyard slot, a W cut clean through it. Drawn on
 * Obelisk's 512 grid with the same 64-wide cuts (public/brand/workpass-symbol.svg), in currentColor
 * so it follows the theme.
 */
export function BrandMark(props: ComponentProps<'svg'>) {
  return (
    <svg viewBox="0 0 512 512" fill="currentColor" aria-hidden="true" {...props}>
      <path fillRule="evenodd" d="M0 121.04V96A96 96 0 0 1 96 0H416A96 96 0 0 1 512 96V121.04L370 326.94L256 161.64L142 326.94ZM224 48H288A32 32 0 0 1 288 112H224A32 32 0 0 1 224 48ZM0 233.76L142 439.66L256 274.36L370 439.66L512 233.76V416A96 96 0 0 1 416 512H96A96 96 0 0 1 0 416Z" />
    </svg>
  )
}
