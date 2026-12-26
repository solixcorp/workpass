import { useQuery } from '@tanstack/react-query'
import { useState, type ReactNode } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { CheckRow, SelectRow, ServerMark, SettingRow, SwitchRow, TypedField } from '@/components/setting-row'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  durationChoices,
  durationText,
  isOn,
  onDay,
  percentToShare,
  settingText,
  stepChoices,
  shareToPercent,
  storedDuration,
  withParticle,
  withRo,
  type SettingEntry,
  type StoredUnit,
  type TypedUnit,
} from '@/lib/admin-settings'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatDay } from '@/lib/format'
import { useSetting, type Setting } from './use-settings'

type Overview = { tasks: Array<{ id: string; count: number }>; security: { activeUsers: number; protectedUsers: number } }

/** The question before a change that can keep people out, with how many it reaches when that is known. */
export function SettingConfirm({ setting }: { setting: Setting }) {
  const harm = setting.question?.harm
  const { data } = useQuery({
    queryKey: ['admin', 'overview'],
    queryFn: () => apiFetch<Overview>('/api/admin/overview'),
    enabled: setting.asking && Boolean(harm?.affected),
  })
  const count =
    !data || !harm?.affected ? null : harm.affected === 'noFactor' ? data.security.activeUsers - data.security.protectedUsers : (data.tasks.find((task) => task.id === 'passwords')?.count ?? 0)
  return (
    <ConfirmDialog
      open={setting.asking}
      title={harm?.title ?? ''}
      description={harm?.description}
      details={count === null ? undefined : [{ label: harm?.affected === 'noFactor' ? '등록할 사람' : '비밀번호 없음', value: `${count}명` }]}
      confirmLabel={harm?.confirmLabel ?? '확인'}
      pending={false}
      onConfirm={() => setting.answer(true)}
      onCancel={() => setting.answer(false)}
    />
  )
}

const mark = (entry: SettingEntry) => (entry.source === 'env' ? <ServerMark /> : undefined)

/** A setting that is on or off, as a switch or as one entry of a list of checkboxes. */
export function OnOffSetting({
  entry,
  as = 'switch',
  hint,
  description = entry.description,
  note,
  name = entry.label,
  done,
}: {
  entry: SettingEntry
  as?: 'switch' | 'check'
  hint?: string
  description?: ReactNode
  /** Something that holds only now; told whether the setting is on. */
  note?: (on: boolean) => ReactNode
  /** What the toast calls it. */
  name?: string
  done?: (on: boolean) => string
}) {
  const setting = useSetting(entry)
  const on = isOn(entry, setting.value)
  const Row = as === 'check' ? CheckRow : SwitchRow
  return (
    <>
      <Row
        id={`setting-${entry.key}`}
        title={entry.label}
        hint={hint}
        mark={mark(entry)}
        description={description}
        note={note?.(on)}
        checked={on}
        saving={setting.saving}
        error={setting.error}
        onChange={(next) => setting.change(next ? 'on' : 'off', done?.(next) ?? `${withParticle(name, '을', '를')} ${next ? '켰어요' : '껐어요'}.`)}
      />
      <SettingConfirm setting={setting} />
    </>
  )
}

/** Only for a value that was changed here and differs from the default: when, and the way back. */
function BackToDefault({ setting }: { setting: Setting }) {
  const { entry } = setting
  if (entry.source !== 'admin' || entry.value === entry.default || setting.saving) return null
  return (
    <span className="text-ink-3">
      <span title={formatDateTime(entry.updatedAt)}>{onDay(formatDay(entry.updatedAt))} 바꿨어요.</span>{' '}
      <Button variant="link" size="xs" className="h-auto px-0 text-[13px] text-ink-2 underline! underline-offset-4" onClick={() => setting.reset('기본값으로 되돌렸어요.')}>
        기본값({settingText(entry, entry.default)})으로
      </Button>
    </span>
  )
}

/** Any other setting, by its type. */
export function ValueSetting({ entry, onDraft }: { entry: SettingEntry; onDraft?: (draft: string | null) => void }) {
  if (entry.type === 'enum') {
    return entry.options?.length === 2 && entry.options.some((option) => option.value === 'on') ? <OnOffSetting entry={entry} /> : <EnumSetting entry={entry} />
  }
  if (entry.type === 'int' && (entry.unit === '초' || entry.unit === '분')) return <DurationSetting entry={entry} unit={entry.unit} />
  if ((entry.type === 'number' || entry.type === 'int') && entry.options?.length) return <EnumSetting entry={entry} />
  return <TypedSetting entry={entry} onDraft={onDraft} />
}

function EnumSetting({ entry }: { entry: SettingEntry }) {
  const setting = useSetting(entry)
  return (
    <>
      <SelectRow
        id={`setting-${entry.key}`}
        title={entry.label}
        mark={mark(entry)}
        description={entry.description}
        value={setting.value}
        options={entry.type !== 'enum' ? stepChoices(entry) : (entry.options ?? [])}
        saving={setting.saving}
        error={setting.error}
        onChange={(value) => setting.change(value, `${entry.label}: ${settingText(entry, value)}`)}
      />
      <SettingConfirm setting={setting} />
    </>
  )
}

const saved = (entry: SettingEntry, value: string) => `${withParticle(entry.label, '을', '를')} ${withRo(settingText(entry, value))} 바꿨어요.`

function TypedSetting({ entry, onDraft }: { entry: SettingEntry; onDraft?: (draft: string | null) => void }) {
  const setting = useSetting(entry)
  const [problem, setProblem] = useState<string | null>(null)
  const share = entry.type === 'number' && entry.min === 0 && entry.max === 1
  const id = `setting-${entry.key}`
  const error = problem ?? setting.error

  function save(typed: string) {
    setProblem(null)
    if (entry.type === 'text') return setting.change(typed, `${withParticle(entry.label, '을', '를')} 바꿨어요.`)
    if (!share) return setting.change(typed, saved(entry, typed))
    const parsed = percentToShare(typed)
    if (parsed.error !== null) return setProblem(parsed.error)
    setting.change(parsed.value, saved(entry, parsed.value))
  }

  return (
    <SettingRow id={id} title={entry.label} mark={mark(entry)} description={entry.description} note={<BackToDefault setting={setting} />} error={error} stacked>
      <TypedField
        // What was saved, or put back, is no longer a draft.
        key={entry.value}
        id={id}
        value={share ? shareToPercent(entry.value) : entry.value}
        suffix={share ? '%' : entry.unit}
        described
        inputMode={entry.type === 'text' ? 'text' : 'decimal'}
        maxLength={entry.maxLength}
        saving={setting.saving}
        error={error}
        onSave={save}
        onDraft={(draft) => {
          if (error) {
            setProblem(null)
            setting.clearError()
          }
          onDraft?.(draft)
        }}
      />
    </SettingRow>
  )
}

const OTHER = 'other'

/** A length of time: the usual ones to choose from, and any other one typed in. */
function DurationSetting({ entry, unit }: { entry: SettingEntry; unit: StoredUnit }) {
  const setting = useSetting(entry)
  const id = `setting-${entry.key}`
  const [typing, setTyping] = useState(false)
  const [typedUnit, setTypedUnit] = useState<TypedUnit>(unit === '초' ? '분' : '시간')
  const [typed, setTyped] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const error = problem ?? setting.error
  const units: TypedUnit[] = unit === '초' ? ['초', '분'] : ['분', '시간']

  function close() {
    setTyping(false)
    setTyped('')
    setProblem(null)
  }
  function save(value: string) {
    setting.change(value, saved(entry, value))
  }

  return (
    <SettingRow id={id} title={entry.label} mark={mark(entry)} description={entry.description} note={<BackToDefault setting={setting} />} error={error} stacked>
      {typing ? (
        <form
          noValidate
          className="flex w-full flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            const parsed = storedDuration(typed, typedUnit, entry, unit)
            if (parsed.error !== null) return setProblem(parsed.error)
            close()
            if (parsed.value !== entry.value) save(parsed.value)
          }}
          onKeyDown={(event) => {
            if (event.key !== 'Escape' || event.defaultPrevented) return
            event.preventDefault()
            close()
          }}
        >
          <TypedDuration id={id} value={typed} unit={typedUnit} units={units} error={error} onValue={setTyped} onUnit={setTypedUnit} />
          <div className="flex justify-end gap-1.5">
            <Button type="button" variant="ghost" size="sm" className="max-sm:min-h-10" onClick={close}>
              취소
            </Button>
            <Button type="submit" size="sm" className="max-sm:min-h-10">
              저장
            </Button>
          </div>
        </form>
      ) : (
        <Select
          value={setting.value}
          onValueChange={(next) => {
            if (setting.saving) return
            setting.clearError()
            if (next === OTHER) setTyping(true)
            else if (next !== entry.value) save(next)
          }}
        >
          <SelectTrigger
            id={id}
            aria-busy={setting.saving || undefined}
            aria-describedby={error ? `${id}-about ${id}-error` : `${id}-about`}
            className={setting.saving ? 'w-full opacity-60 max-sm:min-h-10' : 'w-full max-sm:min-h-10'}
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent position="popper" align="end">
            <SelectGroup>
              {durationChoices({ ...entry, value: setting.value }, unit).map((value) => (
                <SelectItem key={value} value={value}>
                  {durationText(value, unit)}
                </SelectItem>
              ))}
            </SelectGroup>
            <SelectSeparator />
            <SelectGroup>
              <SelectItem value={OTHER}>직접 입력</SelectItem>
            </SelectGroup>
          </SelectContent>
        </Select>
      )}
    </SettingRow>
  )
}

function TypedDuration({
  id,
  value,
  unit,
  units,
  error,
  onValue,
  onUnit,
}: {
  id: string
  value: string
  unit: TypedUnit
  units: readonly TypedUnit[]
  error: string | null
  onValue: (value: string) => void
  onUnit: (unit: TypedUnit) => void
}) {
  return (
    <div className="flex gap-2">
      <Input
        id={id}
        autoFocus
        autoComplete="off"
        inputMode="numeric"
        className="min-w-0 flex-1 max-sm:min-h-10"
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-about ${id}-error` : `${id}-about`}
        value={value}
        onChange={(event) => onValue(event.target.value)}
      />
      <Select value={unit} onValueChange={(next) => onUnit(next as TypedUnit)}>
        <SelectTrigger aria-label="단위" className="w-24 max-sm:min-h-10">
          <SelectValue />
        </SelectTrigger>
        <SelectContent position="popper" align="end">
          <SelectGroup>
            {units.map((name) => (
              <SelectItem key={name} value={name}>
                {name}
              </SelectItem>
            ))}
          </SelectGroup>
        </SelectContent>
      </Select>
    </div>
  )
}
