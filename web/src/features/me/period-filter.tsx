import { useNavigate } from '@tanstack/react-router'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { DateSelect } from '@/components/date-select'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { lastDays, periodLabel, periodProblem, type Period } from './activity-period'

const same = (a: Period | null, b: Period) => a?.from === b.from && a.to === b.to

/** The days the list is of. The choice is in the address, so reload, back and a shared link show the same. */
export function PeriodFilter({ period }: { period: Period | null }) {
  const navigate = useNavigate()
  const [choosing, setChoosing] = useState(false)
  const opener = useRef<HTMLButtonElement>(null)
  const quick = [
    { label: '최근 30일', period: null },
    { label: '최근 7일', period: lastDays(7) },
    { label: '오늘', period: lastDays(1) },
  ]
  const chosen = period ? quick.findIndex((choice) => choice.period && same(period, choice.period)) : 0

  function show(next: Period | null) {
    setChoosing(false)
    void navigate({ to: '/activity', search: next ?? {}, resetScroll: false })
  }

  return (
    <div className="flex flex-col gap-3">
      <div role="group" aria-label="기간" className="flex flex-wrap gap-1">
        {quick.map((choice, index) => (
          <Button key={choice.label} variant={index === chosen ? 'secondary' : 'ghost'} size="sm" className={index === chosen ? 'max-sm:px-2.5' : 'text-ink-2 max-sm:px-2.5'} aria-pressed={index === chosen} onClick={() => show(choice.period)}>
            {choice.label}
          </Button>
        ))}
        <Button ref={opener} variant={chosen < 0 ? 'secondary' : 'ghost'} size="sm" className={chosen < 0 ? 'max-sm:px-2.5' : 'text-ink-2 max-sm:px-2.5'} aria-pressed={chosen < 0} aria-expanded={choosing} onClick={() => setChoosing(!choosing)}>
          {period && chosen < 0 ? periodLabel(period) : '날짜 선택'}
        </Button>
      </div>
      {choosing ? (
        <Days
          period={period}
          onShow={(next) => {
            opener.current?.focus()
            show(next)
          }}
        />
      ) : null}
    </div>
  )
}

/** How many years before this one can be chosen. An older one in the address is offered too. */
const YEARS_BACK = 4

/** Starts at the days the list is of, so that there is always a whole period to change. */
function Days({ period, onShow }: { period: Period | null; onShow: (period: Period) => void }) {
  const [start] = useState(() => period ?? lastDays(30))
  const [from, setFrom] = useState(start.from)
  const [to, setTo] = useState(start.to)
  const [problem, setProblem] = useState<string | null>(null)
  const thisYear = Number(lastDays(1).to.slice(0, 4))
  const years = [Math.min(thisYear - YEARS_BACK, Number(start.from.slice(0, 4))), thisYear] as const

  // Opened by a button: the keyboard goes on to the first choice.
  useEffect(() => document.getElementById('period-from')?.focus(), [])

  function submit(event: FormEvent) {
    event.preventDefault()
    const next = { from, to }
    const wrong = periodProblem(next)
    setProblem(wrong)
    if (!wrong) onShow(next)
  }

  return (
    <form noValidate onSubmit={submit} className="flex flex-col gap-3 rounded-lg border p-4">
      <div className="flex flex-wrap items-end gap-x-5 gap-y-4">
        <Field className="w-auto max-sm:w-full">
          <FieldLabel htmlFor="period-from">시작일</FieldLabel>
          <DateSelect id="period-from" label="시작일" years={years} value={from} onChange={setFrom} />
        </Field>
        <Field className="w-auto max-sm:w-full">
          <FieldLabel htmlFor="period-to">종료일</FieldLabel>
          <DateSelect id="period-to" label="종료일" years={years} value={to} onChange={setTo} />
        </Field>
        <Button type="submit" className="min-h-10 max-sm:w-full">
          보기
        </Button>
      </div>
      {problem ? <FieldError>{problem}</FieldError> : <FieldDescription>하루만 보려면 시작일과 종료일을 같은 날로 고르세요.</FieldDescription>}
    </form>
  )
}
