import { useRef, useState, type FormEvent, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react'
import { cn } from 'cn'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'

/*
 * The rows of the pages where an administrator sets things. A title and one line about it on the left, one
 * control on the right. While a change is saved its control shows the new value and is held: it takes no
 * other change, but keeps the keyboard's focus, which `disabled` would lose.
 */

/** Controls are 40px high under a finger. */
const TOUCH = 'max-sm:min-h-10'

export function SettingSection({ title, description, action, children }: { title: string; description?: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
        <div className="flex min-w-0 flex-col gap-0.5">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{title}</h2>
          {description ? <p className="text-[13px] text-pretty text-ink-2">{description}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </section>
  )
}

/** The box around rows. With `fields` every control has the same width; without, the rows end in switches or buttons. */
export function SettingCard({ fields = false, className, children }: { fields?: boolean; className?: string; children: ReactNode }) {
  return <div className={cn('flex flex-col divide-y rounded-lg border', fields && 'sm:[--field-width:14rem]', className)}>{children}</div>
}

/** What ties a control to the words of its row. */
const describedBy = (id: string, { about, error }: { about?: boolean; error?: boolean }) =>
  [about ? `${id}-about` : null, error ? `${id}-error` : null].filter(Boolean).join(' ') || undefined

export function SettingRow({
  id,
  title,
  hint,
  mark,
  description,
  note,
  error,
  stacked = false,
  children,
}: {
  /** The control's id: the title is its label. Left out for a row without one. */
  id?: string
  title: ReactNode
  /** The technical name, for those who look for it. */
  hint?: string
  mark?: ReactNode
  description?: ReactNode
  /** Something that holds only now, under the description. */
  note?: ReactNode
  error?: string | null
  /** The control stands under the text on phones. */
  stacked?: boolean
  children?: ReactNode
}) {
  const name = (
    <>
      <span>{title}</span>
      {hint ? <span className="font-normal text-ink-3">{hint}</span> : null}
    </>
  )
  return (
    <div
      className={cn(
        'grid items-center gap-x-6 gap-y-2.5 px-4 py-3.5',
        stacked ? 'sm:grid-cols-[minmax(0,1fr)_var(--field-width,auto)]' : 'grid-cols-[minmax(0,1fr)_auto] sm:grid-cols-[minmax(0,1fr)_var(--field-width,auto)]',
      )}
    >
      <div className="flex min-w-0 flex-col gap-0.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {id ? (
            <FieldLabel htmlFor={id} className="gap-1.5 text-sm">
              {name}
            </FieldLabel>
          ) : (
            <h3 className="flex gap-1.5 text-sm leading-snug font-medium text-ink">{name}</h3>
          )}
          {mark}
        </div>
        {description || note ? (
          <div id={id ? `${id}-about` : undefined} className="flex flex-col gap-0.5 text-[13px] leading-[1.55] text-pretty text-ink-2 [&_a]:text-ink [&_a]:underline [&_a]:underline-offset-4">
            {description ? <p>{description}</p> : null}
            {note ? <p>{note}</p> : null}
          </div>
        ) : null}
        {error ? <FieldError id={id ? `${id}-error` : undefined}>{error}</FieldError> : null}
      </div>
      {children ? <div className={cn('flex min-w-0 items-center justify-end', stacked && 'max-sm:justify-stretch')}>{children}</div> : null}
    </div>
  )
}

/** The value comes from the server's own configuration, not from this page. */
export function ServerMark() {
  return (
    <Badge variant="outline" title="서버 설정에 적힌 값이에요. 여기서 바꾸면 바꾼 값을 써요.">
      서버 설정
    </Badge>
  )
}

type RowText = Omit<Parameters<typeof SettingRow>[0], 'id' | 'children' | 'stacked'> & { id: string }

/** On or off, saved at once. */
export function SwitchRow({ checked, saving = false, onChange, ...row }: RowText & { checked: boolean; saving?: boolean; onChange: (checked: boolean) => void }) {
  return (
    <SettingRow {...row}>
      <span className="relative inline-flex">
        {saving ? <Spinner className="wait-in absolute top-0.5 right-full mr-2" /> : null}
        <Switch
          id={row.id}
          checked={checked}
          aria-busy={saving || undefined}
          aria-describedby={describedBy(row.id, { about: Boolean(row.description || row.note), error: Boolean(row.error) })}
          className={cn('max-sm:after:-inset-y-2.5', saving && 'opacity-60')}
          onCheckedChange={(next) => !saving && onChange(next)}
        />
      </span>
    </SettingRow>
  )
}

/** One of a few short choices, saved at once. */
export function SelectRow({
  value,
  options,
  saving = false,
  onChange,
  ...row
}: RowText & { value: string; options: ReadonlyArray<{ value: string; label: string }>; saving?: boolean; onChange: (value: string) => void }) {
  return (
    <SettingRow {...row} stacked>
      <Select value={value} onValueChange={(next) => !saving && next !== value && onChange(next)}>
        <SelectTrigger
          id={row.id}
          aria-busy={saving || undefined}
          aria-describedby={describedBy(row.id, { about: Boolean(row.description || row.note), error: Boolean(row.error) })}
          className={cn('w-full', TOUCH, saving && 'opacity-60')}
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent position="popper" align="end">
          <SelectGroup>
            {options.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectGroup>
        </SelectContent>
      </Select>
    </SettingRow>
  )
}

/** 취소 and 저장 under something that was changed and is not saved yet. */
export function SaveBar({ saving, onCancel, className }: { saving: boolean; onCancel: () => void; className?: string }) {
  return (
    <div className={cn('flex justify-end gap-1.5', className)}>
      <Button type="button" variant="ghost" size="sm" className={TOUCH} aria-disabled={saving || undefined} onClick={() => !saving && onCancel()}>
        취소
      </Button>
      <Button type="submit" size="sm" className={TOUCH} aria-disabled={saving || undefined}>
        {saving ? <Spinner data-icon="inline-start" /> : null}
        저장
      </Button>
    </div>
  )
}

/**
 * A typed value. 저장 and 취소 are there only once it differs from what is stored; Enter saves, Escape cancels.
 * What was typed stays when the server refuses it, so it can be put right.
 */
export function TypedField({
  id,
  value,
  saving = false,
  error,
  described = false,
  suffix,
  onSave,
  onDraft,
  onCancel,
  ...input
}: {
  id: string
  value: string
  saving?: boolean
  error?: string | null
  described?: boolean
  suffix?: ReactNode
  onSave: (value: string) => void
  /** Told about every change, and null when the draft is given up. */
  onDraft?: (draft: string | null) => void
  onCancel?: () => void
  placeholder?: string
  maxLength?: number
  inputMode?: 'numeric' | 'decimal' | 'text'
  className?: string
  autoFocus?: boolean
}) {
  const [draft, setDraft] = useState<string | null>(null)
  const shown = draft ?? value
  const changed = draft !== null && draft.trim() !== value

  function change(next: string | null) {
    setDraft(next)
    onDraft?.(next)
  }
  function cancel() {
    change(null)
    onCancel?.()
  }
  function submit(event: FormEvent) {
    event.preventDefault()
    if (changed && !saving) onSave(shown.trim())
  }

  return (
    <form noValidate onSubmit={submit} className="flex w-full min-w-0 flex-col gap-2">
      <div className="flex items-center gap-2">
        <Input
          {...input}
          id={id}
          autoComplete="off"
          spellCheck={false}
          className={cn('min-w-0 flex-1', TOUCH, input.className)}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(id, { about: described, error: Boolean(error) })}
          value={shown}
          readOnly={saving}
          onChange={(event) => change(event.target.value)}
          onKeyDown={(event) => {
            if (event.key !== 'Escape' || (draft === null && !onCancel) || saving) return
            event.preventDefault()
            event.stopPropagation()
            cancel()
          }}
        />
        {suffix ? <span className="shrink-0 text-sm text-ink-2">{suffix}</span> : null}
      </div>
      {changed ? <SaveBar saving={saving} onCancel={cancel} /> : null}
    </form>
  )
}

export type Choice<T extends string> = {
  value: T
  label: string
  description?: ReactNode
  /** Why this cannot be chosen now. */
  blocked?: string | null
}

/**
 * A few choices that need a sentence each. A click saves. The arrow keys move the mark as they do in every
 * radio group, so there the choice waits for Enter or 저장: nobody turns something on while passing over it.
 */
export function ChoiceList<T extends string>({
  id,
  label,
  value,
  choices,
  saving = false,
  onChange,
}: {
  id: string
  label: string
  value: T
  choices: ReadonlyArray<Choice<T>>
  saving?: boolean
  onChange: (value: T) => void
}) {
  const [draft, setDraft] = useState<T | null>(null)
  const byKeys = useRef(false)
  const pending = draft !== null && draft !== value

  function commit(next: T) {
    setDraft(null)
    if (next !== value) onChange(next)
  }
  function onKeyDown(event: KeyboardEvent) {
    byKeys.current = event.key.startsWith('Arrow')
    if (!pending || !(event.target as HTMLElement).matches('[role=radio]')) return
    if (event.key === 'Enter') {
      event.preventDefault()
      commit(draft)
    }
    if (event.key === 'Escape') {
      event.preventDefault()
      setDraft(null)
    }
  }

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        if (pending) commit(draft)
      }}
      onKeyDownCapture={onKeyDown}
      onPointerDownCapture={(_event: PointerEvent) => {
        byKeys.current = false
      }}
    >
      <RadioGroup
        aria-label={label}
        aria-busy={saving || undefined}
        value={draft ?? value}
        className={cn('gap-0 divide-y rounded-lg border', saving && 'opacity-60')}
        onValueChange={(next) => {
          if (saving) return
          if (byKeys.current) setDraft(next as T)
          else commit(next as T)
        }}
      >
        {choices.map((choice) => (
          <label
            key={choice.value}
            htmlFor={`${id}-${choice.value}`}
            className={cn('flex gap-3 px-4 py-3.5', choice.blocked ? 'cursor-not-allowed' : 'cursor-pointer')}
          >
            <RadioGroupItem
              id={`${id}-${choice.value}`}
              value={choice.value}
              disabled={Boolean(choice.blocked)}
              aria-labelledby={`${id}-${choice.value}-name`}
              aria-describedby={choice.description || choice.blocked ? `${id}-${choice.value}-about` : undefined}
              className="mt-px"
            />
            <span className="flex min-w-0 flex-col gap-0.5">
              <span id={`${id}-${choice.value}-name`} className={cn('text-sm leading-snug font-medium', choice.blocked ? 'text-ink-3' : 'text-ink')}>
                {choice.label}
              </span>
              {choice.description || choice.blocked ? (
                <span id={`${id}-${choice.value}-about`} className="text-[13px] leading-[1.55] text-pretty text-ink-2">
                  {choice.blocked ?? choice.description}
                </span>
              ) : null}
            </span>
          </label>
        ))}
        {pending ? <SaveBar saving={saving} onCancel={() => setDraft(null)} className="px-4 py-2.5" /> : null}
      </RadioGroup>
    </form>
  )
}

/** One entry of "which of these", saved at once. */
export function CheckRow({
  id,
  title,
  hint,
  mark,
  description,
  note,
  error,
  checked,
  saving = false,
  onChange,
}: RowText & { checked: boolean; saving?: boolean; onChange: (checked: boolean) => void }) {
  const about = Boolean(description || note)
  return (
    <div className="flex min-h-10 gap-3 py-2">
      <Checkbox
        id={id}
        checked={checked}
        aria-busy={saving || undefined}
        aria-describedby={describedBy(id, { about, error: Boolean(error) })}
        className={cn('mt-0.5 max-sm:after:-inset-y-3', saving && 'opacity-60')}
        onCheckedChange={(next) => !saving && onChange(next === true)}
      />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <FieldLabel htmlFor={id} className="gap-1.5 text-sm leading-[1.6]">
            <span>{title}</span>
            {hint ? <span className="font-normal text-ink-3">{hint}</span> : null}
          </FieldLabel>
          {mark}
          {saving ? <Spinner className="wait-in" /> : null}
        </div>
        {about ? (
          <div id={`${id}-about`} className="flex flex-col gap-0.5 text-[13px] leading-[1.55] text-pretty text-ink-2 [&_a]:text-ink [&_a]:underline [&_a]:underline-offset-4">
            {description ? <p>{description}</p> : null}
            {note ? <p>{note}</p> : null}
          </div>
        ) : null}
        {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
      </div>
    </div>
  )
}
