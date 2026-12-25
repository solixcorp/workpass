import { useState } from 'react'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

const numbers = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, index) => String(from + index))
const two = (value: string) => value.padStart(2, '0')

/**
 * A day as three Korean choices. The browser's own date field writes its words and order in the browser's
 * language (mm/dd/yyyy), not the page's. `value` is `yyyy-mm-dd`, or empty until all three are chosen.
 * `years` are the first and the last one to choose from: without it, this year and the next three.
 */
export function DateSelect({ id, label, value, onChange, years }: { id: string; label: string; value: string; onChange: (value: string) => void; years?: readonly [first: number, last: number] }) {
  const [parts, setParts] = useState(() => {
    const [year = '', month = '', day = ''] = value.split('-')
    return { year, month: month && String(Number(month)), day: day && String(Number(day)) }
  })
  const [thisYear] = useState(() => new Date().getFullYear())
  const daysIn = (year: string, month: string) => new Date(Number(year || thisYear), Number(month || 1), 0).getDate()

  function choose(part: keyof typeof parts, chosen: string) {
    const next = { ...parts, [part]: chosen }
    // 31 does not survive a change to February.
    if (Number(next.day) > daysIn(next.year, next.month)) next.day = ''
    setParts(next)
    onChange(next.year && next.month && next.day ? `${next.year}-${two(next.month)}-${two(next.day)}` : '')
  }

  const choices = [
    { part: 'year', name: '연도', unit: '년', options: numbers(...(years ?? ([thisYear, thisYear + 3] as const))), width: 'w-28' },
    { part: 'month', name: '월', unit: '월', options: numbers(1, 12), width: 'w-20' },
    { part: 'day', name: '일', unit: '일', options: numbers(1, daysIn(parts.year, parts.month)), width: 'w-20' },
  ] as const

  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-2">
      {choices.map(({ part, name, unit, options, width }) => (
        <Select key={part} value={parts[part]} onValueChange={(chosen) => choose(part, chosen)}>
          <SelectTrigger id={part === 'year' ? id : undefined} aria-label={`${label} ${name}`} className={`min-h-10 ${width}`}>
            <SelectValue placeholder={name} />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {options.map((option) => (
                <SelectItem key={option} value={option}>
                  {option}
                  {unit}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      ))}
    </div>
  )
}
