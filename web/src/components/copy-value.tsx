import { cn } from 'cn'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { CopyButton } from './copy-button'

/**
 * A value to read whole and copy: an address, an id, a key. It wraps wherever it must instead of hiding its end in
 * a read-only input, and the copy button stays beside its first line.
 */
export function CopyValue({ label, value, mono = true, className }: { label: string; value: string; mono?: boolean; className?: string }) {
  return (
    <div role="group" aria-label={label} className={cn('flex min-w-0 items-start gap-2 rounded-md bg-tint p-2 pl-2.5', className)}>
      <code className={cn('min-h-6 min-w-0 flex-1 py-0.5 text-[13px] leading-5 break-all whitespace-pre-wrap text-ink', mono ? 'font-mono' : 'font-sans')}>{value}</code>
      <CopyButton text={value} label={`${label} 복사`} disabled={!value} />
    </div>
  )
}

/** A shown label, the value whole with its copy button, and a word about it. */
export function Address({ label, value, hint, mono = true }: { label: string; value: string; hint?: string; mono?: boolean }) {
  return (
    <Field className="min-w-0">
      <FieldLabel asChild>
        <span>{label}</span>
      </FieldLabel>
      <CopyValue label={label} value={value} mono={mono} />
      {hint ? <FieldDescription className="break-keep">{hint}</FieldDescription> : null}
    </Field>
  )
}
