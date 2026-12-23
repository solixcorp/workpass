import { useEffect, useState, type ComponentProps } from 'react'
import { Button } from '@/components/ui/button'

/** Copies one line and says so in place for a moment. */
export function CopyButton({ text, label, ...props }: { text: string; label: string } & Omit<ComponentProps<typeof Button>, 'children' | 'onClick'>) {
  const [said, setSaid] = useState<'copied' | 'failed' | null>(null)
  useEffect(() => {
    if (!said) return
    const timer = setTimeout(() => setSaid(null), 1600)
    return () => clearTimeout(timer)
  }, [said])
  return (
    <Button
      type="button"
      variant="outline"
      size="xs"
      aria-label={said ? undefined : label}
      onClick={() => {
        // Not every browser and page may write to the clipboard: say so instead of pretending.
        void Promise.resolve()
          .then(() => navigator.clipboard.writeText(text))
          .then(() => setSaid('copied'), () => setSaid('failed'))
      }}
      {...props}
    >
      <span aria-live="polite">{said === 'copied' ? '복사됨' : said === 'failed' ? '복사 안 됨' : '복사'}</span>
    </Button>
  )
}
