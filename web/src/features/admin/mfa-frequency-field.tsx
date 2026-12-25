import { Field, FieldContent, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { FREQUENCIES, type Frequency } from './mfa-frequency'

/** Under "2차 인증 필수": how often it is asked. The time is there only for the choice that needs one. */
export function MfaFrequencyField({ value, problem, onChange, note }: { value: Frequency; problem: string | null; onChange: (value: Frequency) => void; note?: string }) {
  return (
    <FieldSet>
      <FieldLegend variant="label">2차 인증을 묻는 때</FieldLegend>
      <RadioGroup value={value.every} onValueChange={(every) => onChange({ ...value, every: every as Frequency['every'] })}>
        {FREQUENCIES.map(({ every, label, hint }) => (
          <div key={every} className="flex flex-col gap-2.5">
            <Field orientation="horizontal">
              <RadioGroupItem id={`mfa-every-${every}`} value={every} aria-describedby={`mfa-every-${every}-hint`} />
              <FieldContent>
                <FieldLabel htmlFor={`mfa-every-${every}`}>{label}</FieldLabel>
                <FieldDescription id={`mfa-every-${every}-hint`}>{hint}</FieldDescription>
              </FieldContent>
            </Field>
            {every === 'time' && value.every === 'time' ? (
              <Field data-invalid={problem ? true : undefined} className="pl-6.5">
                <div className="flex items-center gap-2">
                  <Input
                    id="mfa-every-amount"
                    aria-label="다시 묻기까지의 시간"
                    aria-invalid={problem ? true : undefined}
                    aria-describedby={problem ? 'mfa-every-problem' : 'mfa-every-range'}
                    inputMode="numeric"
                    autoComplete="off"
                    maxLength={5}
                    className="w-20"
                    value={value.amount}
                    onChange={(event) => onChange({ ...value, amount: event.target.value })}
                  />
                  <Select value={value.unit} onValueChange={(unit) => onChange({ ...value, unit: unit as Frequency['unit'] })}>
                    <SelectTrigger aria-label="시간 단위" className="w-24">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="minutes">분</SelectItem>
                      <SelectItem value="hours">시간</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {problem ? <FieldError id="mfa-every-problem">{problem}</FieldError> : <FieldDescription id="mfa-every-range">1분에서 24시간까지 정할 수 있어요.</FieldDescription>}
              </Field>
            ) : null}
          </div>
        ))}
      </RadioGroup>
      {note ? <FieldDescription>{note}</FieldDescription> : null}
    </FieldSet>
  )
}
