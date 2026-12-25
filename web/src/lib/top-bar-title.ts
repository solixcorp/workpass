/** The page's name as the bar shows it: the heading's words on one line. */
export function headingText(heading: Element | null): string {
  return heading?.textContent?.replace(/\s+/g, ' ').trim() ?? ''
}

/** A heading that has gone up under the bar; one not laid out (no box) or still below it is not. */
export function scrolledUnder(rect: Pick<DOMRectReadOnly, 'bottom' | 'width' | 'height'>, barBottom: number): boolean {
  return rect.width > 0 && rect.height > 0 && rect.bottom <= barBottom
}
