import { ArrowDownIcon, ArrowUpIcon, Trash2Icon } from 'lucide-react'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Badge } from '@/components/ui/badge'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { TURN_OFF_FIRST } from '@/features/integrations/hub-parts'
import { RowMenu } from '../list-parts'

export type Question = { id: string; label: string; required: boolean; about: string; enabled?: boolean }

/** Questions people are asked: pressing one opens it, the menu moves or deletes it, and one that can rest has a switch. */
export function QuestionList({
  questions,
  busy,
  onOpen,
  onMove,
  onDelete,
  onToggle,
}: {
  questions: readonly Question[]
  busy: boolean
  onOpen: (index: number) => void
  onMove: (from: number, to: number) => void
  onDelete: (index: number) => void
  onToggle?: (index: number, enabled: boolean) => void
}) {
  return (
    <ul className="flex w-full flex-col divide-y">
      {questions.map((question, index) => {
        const blocked = question.enabled === true
        return (
          <li key={question.id} className="flex items-center gap-2 pr-2">
            <button
              type="button"
              className="flex min-w-0 flex-1 flex-col gap-0.5 rounded-md py-2.5 pr-2 pl-4 text-left outline-none hover:bg-tint focus-visible:shadow-(--focus-ring)"
              onClick={() => onOpen(index)}
            >
              <span className="flex max-w-full items-center gap-2 text-sm font-medium text-ink">
                <span className="truncate">{question.label}</span>
                {question.required ? <Badge variant="outline">필수</Badge> : null}
              </span>
              <span className="max-w-full truncate text-[13px] text-ink-2">{question.about}</span>
            </button>
            {onToggle ? (
              <Switch
                className="mx-1.5 max-sm:after:-inset-y-2.5"
                aria-label={`${question.label} 묻기`}
                checked={question.enabled}
                aria-busy={busy || undefined}
                onCheckedChange={(enabled) => !busy && onToggle(index, enabled)}
              />
            ) : null}
            <RowMenu label={question.label}>
              <DropdownMenuItem disabled={busy || index === 0} onSelect={() => onMove(index, index - 1)}>
                <ArrowUpIcon />
                위로
              </DropdownMenuItem>
              <DropdownMenuItem disabled={busy || index === questions.length - 1} onSelect={() => onMove(index, index + 1)}>
                <ArrowDownIcon />
                아래로
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant={blocked ? 'default' : 'destructive'} disabled={busy || blocked} onSelect={() => onDelete(index)}>
                <Trash2Icon />
                <span className="flex flex-col">
                  삭제
                  {blocked ? <span className="text-xs">{TURN_OFF_FIRST}</span> : null}
                </span>
              </DropdownMenuItem>
            </RowMenu>
          </li>
        )
      })}
    </ul>
  )
}

export function AttributeKeyField({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>답을 저장할 속성</FieldLabel>
      <Input id={id} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} className="font-mono" placeholder="department" value={value} onChange={(event) => onChange(event.target.value)} />
      <FieldDescription>앱에 보낼 정보나 그룹 규칙에서 이 이름으로 답을 찾아요. 영문, 숫자, _ . : - 만 쓸 수 있어요.</FieldDescription>
    </Field>
  )
}

export function RequiredField({ id, description, checked, onChange }: { id: string; description: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <Field orientation="horizontal">
      <FieldContent>
        <FieldLabel htmlFor={id}>꼭 답하게 하기</FieldLabel>
        <FieldDescription>{description}</FieldDescription>
      </FieldContent>
      <Switch id={id} checked={checked} onCheckedChange={onChange} />
    </Field>
  )
}
