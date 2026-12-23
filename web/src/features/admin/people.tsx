import { useQuery } from '@tanstack/react-query'
import { UserRoundIcon, XIcon } from 'lucide-react'
import { useId } from 'react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Skeleton } from '@/components/ui/skeleton'
import { PersonPicker, type PickedPerson } from '@/features/audit/person-picker'
import { groupNamesQuery } from './governance-data'

/** Several people, found one after another. */
export function PeopleField({ label, description, value, onChange }: { label: string; description?: string; value: PickedPerson[]; onChange: (people: PickedPerson[]) => void }) {
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {value.length ? (
        <ul className="flex flex-wrap gap-1.5">
          {value.map((person) => (
            <li key={person.id} className="flex h-8 max-w-full items-center gap-1.5 rounded-md border bg-tint pr-0.5 pl-2.5 text-[13px]">
              <UserRoundIcon className="size-3.5 shrink-0 text-ink-2" />
              <span className="truncate font-medium text-ink" title={person.email}>
                {person.name}
              </span>
              <Button type="button" variant="ghost" size="icon-xs" aria-label={`${person.name} 빼기`} onClick={() => onChange(value.filter((entry) => entry.id !== person.id))}>
                <XIcon />
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
      <PersonPicker
        id={id}
        className="w-full"
        placeholder="이름이나 이메일로 찾기"
        value={null}
        exclude={value.map((person) => person.id)}
        onChange={(person) => person && onChange([...value, person])}
      />
      {description ? <FieldDescription>{description}</FieldDescription> : null}
    </Field>
  )
}

/** Groups by name, each with its checkbox. */
export function GroupChecklist({ legend, description, value, onChange }: { legend: string; description?: string; value: string[]; onChange: (ids: string[]) => void }) {
  const id = useId()
  const { data, error, isPending } = useQuery(groupNamesQuery)
  return (
    <Field role="group" aria-labelledby={`${id}-legend`}>
      <FieldLabel asChild>
        <span id={`${id}-legend`}>{legend}</span>
      </FieldLabel>
      {isPending ? (
        <Skeleton className="h-16 rounded-md" />
      ) : error ? (
        <p className="text-[13px] text-danger-text">그룹을 불러오지 못했어요.</p>
      ) : data.length === 0 ? (
        <p className="text-[13px] text-ink-2">그룹이 없어요. 그룹 메뉴에서 먼저 만드세요.</p>
      ) : (
        <FieldGroup className="max-h-44 gap-3 overflow-y-auto rounded-md border p-3.5">
          {data.map((group) => (
            <Field key={group.id} orientation="horizontal">
              <Checkbox
                id={`${id}-${group.id}`}
                checked={value.includes(group.id)}
                onCheckedChange={(on) => onChange(on === true ? [...value, group.id] : value.filter((entry) => entry !== group.id))}
              />
              <FieldLabel htmlFor={`${id}-${group.id}`} className="min-w-0 truncate">
                {group.name}
              </FieldLabel>
            </Field>
          ))}
        </FieldGroup>
      )}
      {description ? <FieldDescription>{description}</FieldDescription> : null}
    </Field>
  )
}
