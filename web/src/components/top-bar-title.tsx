import { useEffect, useState, type RefObject } from 'react'
import { headingText, scrolledUnder } from '@/lib/top-bar-title'

/**
 * On a phone the top bar holds only the menu and the bell, and the page's name is the big heading under it. Once
 * that heading has scrolled up under the bar, its name shows in the middle of the bar; back at the top it goes
 * again. It reads the first h1 of `content`, whatever page put it there, so a page loaded late or another page on
 * the same route is followed as well. The h1 stays the heading for screen readers: this copy is hidden from them.
 */
export function TopBarTitle({ content, bar }: { content: RefObject<HTMLElement | null>; bar: RefObject<HTMLElement | null> }) {
  const [heading, setHeading] = useState<Element | null>(null)
  const [title, setTitle] = useState('')
  const [shown, setShown] = useState(false)

  useEffect(() => {
    const root = content.current
    if (!root) return
    const read = () => {
      const next = root.querySelector('h1')
      setHeading((previous) => (previous === next ? previous : next))
      setTitle(headingText(next))
    }
    read()
    const mutations = new MutationObserver(read)
    mutations.observe(root, { childList: true, subtree: true, characterData: true })
    return () => mutations.disconnect()
  }, [content])

  useEffect(() => {
    if (!heading) return
    const barBottom = bar.current?.offsetHeight ?? 52
    const seen = new IntersectionObserver(
      ([entry]) => setShown(Boolean(entry) && !entry!.isIntersecting && scrolledUnder(entry!.boundingClientRect, barBottom)),
      { rootMargin: `-${barBottom}px 0px 0px 0px` },
    )
    seen.observe(heading)
    return () => seen.disconnect()
  }, [heading, bar])

  return (
    <span
      aria-hidden
      data-shown={Boolean(heading && title) && shown}
      className="top-bar-title pointer-events-none absolute inset-x-14 truncate text-center text-[15px] font-semibold tracking-[-0.01em] text-ink md:hidden"
    >
      {title}
    </span>
  )
}
