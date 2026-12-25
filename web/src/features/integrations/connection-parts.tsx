import { useQuery } from '@tanstack/react-query'
import { MoreHorizontalIcon, PlusIcon, SearchIcon, Trash2Icon } from 'lucide-react'
import { useEffect, useId, useState, type ComponentProps, type FormEvent, type ReactNode } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, FieldContent, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { TableCell, TableHead } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { PersonPicker, type PickedPerson } from '@/features/audit/person-picker'
import { slugify } from '@/lib/integrations'
import type { Failure } from './connection-rules'
import { allGroupsQuery, useFieldMessage } from './use-connections'

// ─── The list: one table per kind of connection ───

export function AddButton({ children, onClick }: { children: ReactNode; onClick: () => void }) {
  return (
    <Button variant="outline" size="sm" onClick={onClick}>
      <PlusIcon data-icon="inline-start" />
      {children}
    </Button>
  )
}

type ListQuery = { isPending: boolean; isError: boolean; isFetching: boolean; refetch: () => unknown }

export function LoadFailure({ query, children }: { query: ListQuery; children: ReactNode }) {
  return (
    <Alert variant="destructive">
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        <span>{children}</span>
        <Button type="button" variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
          {query.isFetching ? <Spinner data-icon="inline-start" /> : null}
          다시 불러오기
        </Button>
      </AlertDescription>
    </Alert>
  )
}

export function NameCell({ name, enabled, detail }: { name: string; enabled: boolean; detail: string }) {
  return (
    <TableCell>
      <div className="flex max-w-60 min-w-0 flex-col">
        <span className="flex items-center gap-2">
          <span className="truncate font-medium text-ink" title={name}>{name}</span>
          {/* The switch at the end of the row says it is on; only the exception is named. */}
          {enabled ? null : <Badge variant="outline" className="shrink-0">꺼짐</Badge>}
        </span>
        <span className="truncate font-mono text-xs text-ink-3">{detail}</span>
      </div>
    </TableCell>
  )
}

export function TextCell({ children, mono, title }: { children: ReactNode; mono?: boolean; title?: string }) {
  return (
    <TableCell className="text-ink-2">
      <span className={mono ? 'block max-w-64 truncate font-mono text-xs' : 'block max-w-44 truncate'} title={title}>{children}</span>
    </TableCell>
  )
}

export function ActionsHead() {
  return <TableHead className="w-px bg-background sm:sticky sm:right-0">사용</TableHead>
}

export type MenuAction = { label: string; icon: ReactNode; onSelect: () => void; disabled?: boolean }

/** On or off, the one thing done most to a row, and the rest in a menu; delete comes last and waits until the row is off. */
export function RowControls({
  name,
  enabled,
  pending,
  onToggle,
  onEdit,
  onDelete,
  direct,
  menu = [],
  offWarning,
}: {
  name: string
  enabled: boolean
  pending: boolean
  onToggle: (enabled: boolean) => void
  /** Opens the row's form; a row without one names its own direct action. */
  onEdit?: () => void
  onDelete: () => void
  direct?: { label: string; onSelect: () => void }
  menu?: MenuAction[]
  /** Who is shut out by turning this off. With it, turning off asks first. */
  offWarning?: string
}) {
  const [asking, setAsking] = useState(false)
  const main = onEdit ? { label: '편집', onSelect: onEdit } : direct
  return (
    <TableCell className="w-px bg-background sm:sticky sm:right-0">
      <div className="flex items-center justify-end gap-1">
        <Switch aria-label={`${name} 사용`} className="mr-1" checked={enabled} disabled={pending} onCheckedChange={(on) => (!on && offWarning ? setAsking(true) : onToggle(on))} />
        {main ? (
          <Button variant="outline" size="sm" aria-label={`${name} ${main.label}`} onClick={main.onSelect}>
            {main.label}
          </Button>
        ) : null}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label={`${name} 더 보기`}>
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-52">
            {menu.map((action) => (
              <DropdownMenuItem key={action.label} disabled={action.disabled} onSelect={action.onSelect}>
                {action.icon}
                {action.label}
              </DropdownMenuItem>
            ))}
            {menu.length ? <DropdownMenuSeparator /> : null}
            <DropdownMenuItem variant="destructive" disabled={enabled || pending} onSelect={onDelete}>
              <Trash2Icon />
              {enabled ? '삭제 (먼저 꺼요)' : '삭제'}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      {offWarning ? (
        <ConfirmDialog
          open={asking}
          title={`${name} 사용을 끌까요?`}
          description={offWarning}
          confirmLabel="끄기"
          pending={pending}
          onCancel={() => setAsking(false)}
          onConfirm={() => {
            setAsking(false)
            onToggle(false)
          }}
        />
      ) : null}
    </TableCell>
  )
}

// ─── What the other side needs ───

export type Address = { label: string; value: string; hint?: string }

/** Fixed addresses of this server, on the page itself. */
export function AddressBlock({ items, children }: { items: Address[]; children?: ReactNode }) {
  return (
    <div className="flex flex-col divide-y rounded-lg border">
      {items.map((item) => (
        <div key={item.label} className="grid gap-x-6 gap-y-2 px-4 py-3 md:grid-cols-[17rem_minmax(0,1fr)] md:items-center">
          <div className="flex flex-col gap-0.5">
            <span className="text-sm font-medium text-ink">{item.label}</span>
            {item.hint ? <span className="text-[13px] text-pretty text-ink-2">{item.hint}</span> : null}
          </div>
          <CopyField label={item.label} value={item.value} />
        </div>
      ))}
      {children}
    </div>
  )
}

/** Addresses inside a form that is still being filled in: the other side wants them first. */
export function AddressPreview({ items }: { items: Address[] }) {
  return (
    <div className="flex min-w-0 flex-col gap-4">
      {items.map((item) => (
        <Field key={item.label}>
          <FieldLabel asChild>
            <span>{item.label}</span>
          </FieldLabel>
          <CopyField label={item.label} value={item.value} />
          {item.hint ? <FieldDescription>{item.hint}</FieldDescription> : null}
        </Field>
      ))}
    </div>
  )
}

// ─── Forms ───

/** The dialog around every form here: a problem with one field moves there, the rest shows above the buttons. */
export function FormDialog({
  title,
  description,
  pending,
  failure,
  submitLabel = '저장',
  onSubmit,
  onClose,
  children,
}: {
  title: string
  description: string
  pending: boolean
  failure: Failure | null
  submitLabel?: string
  onSubmit: () => void
  onClose: () => void
  children: ReactNode
}) {
  const formId = useId()
  useEffect(() => {
    if (!failure?.field) return
    const field = document.getElementById(failure.field)
    field?.focus()
    field?.scrollIntoView({ block: 'center' })
  }, [failure])

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!pending) onSubmit()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !pending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <form id={formId} className="min-w-0" onSubmit={submit} noValidate>
          <FieldGroup>{children}</FieldGroup>
        </form>
        {failure && !failure.field ? (
          <Alert variant="destructive">
            <AlertDescription>{failure.message}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={pending} onClick={onClose}>취소</Button>
          <Button type="submit" form={formId} disabled={pending}>
            {pending ? <Spinner data-icon="inline-start" /> : null}
            {submitLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

type FieldShell = { id: string; label: string; description?: ReactNode; failure: Failure | null }

function Shell({ id, label, description, message, children }: Omit<FieldShell, 'failure'> & { message: string | null; children: ReactNode }) {
  return (
    <Field data-invalid={message ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {children}
      {description ? <FieldDescription id={`${id}-note`}>{description}</FieldDescription> : null}
      {message ? <FieldError>{message}</FieldError> : null}
    </Field>
  )
}

export function TextField({
  id,
  label,
  description,
  failure,
  value,
  onChange,
  ...input
}: FieldShell & { value: string; onChange: (value: string) => void } & Omit<ComponentProps<typeof Input>, 'id' | 'value' | 'onChange'>) {
  const message = useFieldMessage(failure, id, value)
  // A value that is fixed (the identifier of a saved connection) is shown whole, not in an input that hides its end.
  if (input.readOnly) {
    return (
      <Shell id={id} label={label} description={description} message={message}>
        <div id={id} role="textbox" aria-readonly="true" aria-label={label} aria-describedby={description ? `${id}-note` : undefined} className="min-h-9 rounded-md border bg-tint px-3 py-2 text-sm leading-5 break-all text-ink">
          {value}
        </div>
      </Shell>
    )
  }
  return (
    <Shell id={id} label={label} description={description} message={message}>
      <Input
        id={id}
        value={value}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={message ? true : undefined}
        aria-describedby={description ? `${id}-note` : undefined}
        onChange={(event) => onChange(event.target.value)}
        {...input}
      />
    </Shell>
  )
}

/** The name, and the identifier made from it until the administrator types their own. It is fixed once saved. */
export function NameFields({
  prefix,
  name,
  slug,
  editing,
  slugHint,
  maxLength = 128,
  placeholder,
  slugPlaceholder,
  failure,
  onChange,
}: {
  prefix: string
  name: string
  slug: string
  editing: boolean
  slugHint: string
  maxLength?: number
  placeholder?: string
  slugPlaceholder: string
  failure: Failure | null
  onChange: (fields: { name?: string; slug?: string }) => void
}) {
  const [ownSlug, setOwnSlug] = useState(editing)
  return (
    <>
      <TextField
        id={`${prefix}-name`}
        label="이름"
        failure={failure}
        maxLength={maxLength}
        placeholder={placeholder}
        value={name}
        onChange={(next) => onChange({ name: next, ...(ownSlug ? {} : { slug: slugify(next).replace(/-+$/, '') }) })}
      />
      <TextField
        id={`${prefix}-slug`}
        label="식별자"
        description={editing ? '만든 뒤에는 바꿀 수 없어요.' : slugHint}
        failure={failure}
        maxLength={63}
        readOnly={editing}
        placeholder={slugPlaceholder}
        value={slug}
        onChange={(next) => {
          setOwnSlug(true)
          onChange({ slug: next })
        }}
      />
    </>
  )
}

export function AreaField({
  id,
  label,
  description,
  failure,
  value,
  onChange,
  ...area
}: FieldShell & { value: string; onChange: (value: string) => void } & Omit<ComponentProps<typeof Textarea>, 'id' | 'value' | 'onChange'>) {
  const message = useFieldMessage(failure, id, value)
  return (
    <Shell id={id} label={label} description={description} message={message}>
      <Textarea
        id={id}
        value={value}
        rows={2}
        spellCheck={false}
        aria-invalid={message ? true : undefined}
        aria-describedby={description ? `${id}-note` : undefined}
        onChange={(event) => onChange(event.target.value)}
        {...area}
      />
    </Shell>
  )
}

export function ChoiceField<T extends string>({
  id,
  label,
  description,
  failure,
  value,
  options,
  onChange,
  placeholder,
  disabled,
}: FieldShell & { value: T | ''; options: ReadonlyArray<{ value: T; label: string }>; onChange: (value: T) => void; placeholder?: string; disabled?: boolean }) {
  const message = useFieldMessage(failure, id, value)
  return (
    <Shell id={id} label={label} description={description} message={message}>
      <Select value={value} disabled={disabled} onValueChange={(next) => onChange(next as T)}>
        <SelectTrigger id={id} className="w-full" aria-invalid={message ? true : undefined} aria-describedby={description ? `${id}-note` : undefined}>
          <SelectValue placeholder={placeholder} />
        </SelectTrigger>
        <SelectContent position="popper">
          <SelectGroup>
            {options.map((option) => (
              <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>
            ))}
          </SelectGroup>
        </SelectContent>
      </Select>
    </Shell>
  )
}

const OWN = '(own)'

/** Choose a known value by its name, or type one that is not in the list. */
export function ChoiceOrTextField({
  id,
  label,
  description,
  failure,
  value,
  options,
  onChange,
  placeholder,
  ownLabel,
  ownPlaceholder,
  loading = false,
}: FieldShell & {
  value: string
  options: ReadonlyArray<{ value: string; label: string }>
  onChange: (value: string) => void
  placeholder: string
  ownLabel: string
  ownPlaceholder: string
  loading?: boolean
}) {
  const [own, setOwn] = useState(false)
  const typing = !loading && (own || (value !== '' && !options.some((option) => option.value === value)))
  const message = useFieldMessage(failure, id, value)
  const invalid = message ? true : undefined
  return (
    <Shell id={id} label={label} description={description} message={message}>
      <Select
        value={typing ? OWN : value}
        disabled={loading}
        onValueChange={(next) => {
          setOwn(next === OWN)
          onChange(next === OWN ? '' : next)
        }}
      >
        <SelectTrigger id={typing ? undefined : id} aria-label={typing ? `${label} 고르기` : undefined} className="w-full" aria-invalid={typing ? undefined : invalid}>
          <SelectValue placeholder={loading ? '불러오는 중…' : placeholder} />
        </SelectTrigger>
        <SelectContent position="popper">
          <SelectGroup>
            {options.map((option) => (
              <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>
            ))}
            <SelectItem value={OWN}>{ownLabel}</SelectItem>
          </SelectGroup>
        </SelectContent>
      </Select>
      {typing ? (
        <Input
          id={id}
          autoComplete="off"
          spellCheck={false}
          className="font-mono text-[13px]"
          placeholder={ownPlaceholder}
          aria-invalid={invalid}
          value={value}
          onChange={(event) => {
            setOwn(true)
            onChange(event.target.value)
          }}
        />
      ) : null}
    </Shell>
  )
}

export function SwitchField({ id, label, description, checked, onChange }: { id: string; label: string; description: ReactNode; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <Field orientation="horizontal">
      <FieldContent>
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <FieldDescription id={`${id}-note`}>{description}</FieldDescription>
      </FieldContent>
      <Switch id={id} checked={checked} aria-describedby={`${id}-note`} onCheckedChange={onChange} />
    </Field>
  )
}

export type CheckOption = { id: string; name: string; hint?: string }

/** Choose several by name. A stored choice that is gone from the list stays visible, so it can be let go. */
export function CheckListField({
  id,
  label,
  description,
  failure,
  options,
  selected,
  onChange,
  query,
  loadFailure,
  empty,
  missing,
}: FieldShell & {
  options: CheckOption[]
  selected: string[]
  onChange: (ids: string[]) => void
  query: ListQuery
  loadFailure: string
  empty: string
  missing: string
}) {
  const [term, setTerm] = useState('')
  const message = useFieldMessage(failure, id, selected)
  const gone = query.isPending ? [] : selected.filter((value) => !options.some((option) => option.id === value))
  const all: CheckOption[] = [...options, ...gone.map((value) => ({ id: value, name: missing, hint: value }))]
  const needle = term.trim().toLowerCase()
  const shown = needle ? all.filter((option) => `${option.name} ${option.hint ?? ''}`.toLowerCase().includes(needle)) : all
  return (
    <FieldSet id={id} tabIndex={-1} className="gap-2 outline-none" aria-describedby={message ? `${id}-problem` : undefined}>
      <FieldLegend variant="label">{label}</FieldLegend>
      {description ? <FieldDescription>{description}</FieldDescription> : null}
      {query.isPending ? <Skeleton className="h-20 rounded-md" /> : null}
      {query.isError ? <LoadFailure query={query}>{loadFailure}</LoadFailure> : null}
      {all.length > 8 ? (
        <InputGroup>
          <InputGroupAddon>
            <SearchIcon />
          </InputGroupAddon>
          <InputGroupInput aria-label={`${label} 검색`} placeholder="이름으로 찾기" value={term} onChange={(event) => setTerm(event.target.value)} />
        </InputGroup>
      ) : null}
      {all.length ? (
        <div className="flex max-h-52 flex-col gap-3 overflow-y-auto rounded-md border p-3.5">
          {shown.map((option) => (
            <Field key={option.id} orientation="horizontal">
              <Checkbox
                id={`${id}-${option.id}`}
                checked={selected.includes(option.id)}
                onCheckedChange={(on) => onChange(on === true ? [...selected, option.id] : selected.filter((value) => value !== option.id))}
              />
              <FieldLabel htmlFor={`${id}-${option.id}`} className="min-w-0 flex-wrap gap-x-2 gap-y-0">
                <span className="break-all">{option.name}</span>
                {option.hint ? <span className="font-mono text-xs font-normal break-all text-ink-3">{option.hint}</span> : null}
              </FieldLabel>
            </Field>
          ))}
          {shown.length === 0 ? <p className="text-[13px] text-ink-2">찾는 이름이 없어요.</p> : null}
        </div>
      ) : query.isPending || query.isError ? null : (
        <p className="text-[13px] text-ink-2">{empty}</p>
      )}
      {message ? <FieldError id={`${id}-problem`}>{message}</FieldError> : null}
    </FieldSet>
  )
}

export function GroupsField({ id, label, description, failure, selected, onChange }: FieldShell & { selected: string[]; onChange: (ids: string[]) => void }) {
  const groups = useQuery(allGroupsQuery)
  return (
    <CheckListField
      id={id}
      label={label}
      description={description}
      failure={failure}
      options={groups.data ?? []}
      selected={selected}
      onChange={onChange}
      query={groups}
      loadFailure="그룹을 불러오지 못했어요."
      empty="그룹이 없어요. 그룹 메뉴에서 먼저 만들어 주세요."
      missing="삭제된 그룹"
    />
  )
}

/** One person, found by name or email. */
export function PersonField({ id, label, description, failure, value, onChange }: FieldShell & { value: PickedPerson | null; onChange: (person: PickedPerson | null) => void }) {
  return (
    <Shell id={id} label={label} description={description} message={useFieldMessage(failure, id, value)}>
      <PersonPicker id={id} className="w-full" placeholder="이름이나 이메일로 찾기" value={value} onChange={onChange} />
    </Shell>
  )
}
