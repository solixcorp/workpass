import { useState } from 'react'
import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import type { Binding, BindingTarget, NotificationRule, PolicyType } from '@/lib/policies'
import { rulesOf } from './policy-data'
import { appChoices, destinations, placesFor, type AppRow, type Target } from './policy-logic'

const CHOICE: Partial<Record<BindingTarget | 'none', { title: string; help?: string }>> = {
  login: { title: '로그인할 때', help: '모든 사용자' },
  application: { title: '앱에 로그인할 때', help: '고른 앱 하나' },
  password_entry: { title: '비밀번호를 정할 때' },
  notification_rule: { title: '알림을 보낼 때' },
  none: { title: '나중에 정하기' },
}

const TYPED = '__typed'
const NEW = 'new'

/** A short list of choices, one radio each. */
export function Choices({
  id,
  legend,
  value,
  options,
  onChange,
}: {
  id: string
  legend: string
  value: string
  options: Array<{ value: string; title: string; help?: string }>
  onChange: (value: string) => void
}) {
  return (
    <FieldSet className="gap-2">
      <FieldLegend variant="label">{legend}</FieldLegend>
      <RadioGroup value={value} onValueChange={onChange} className="gap-0">
        {options.map((option) => (
          <label key={option.value} htmlFor={`${id}-${option.value}`} className="flex min-h-10 cursor-pointer items-center gap-2.5 py-1 text-sm sm:min-h-8">
            <RadioGroupItem id={`${id}-${option.value}`} value={option.value} />
            <span>
              {option.title}
              {option.help ? <span className="ml-2 text-[13px] text-ink-3">{option.help}</span> : null}
            </span>
          </label>
        ))}
      </RadioGroup>
    </FieldSet>
  )
}

/** Where a policy is applied: only the places where its kind can be checked. */
export function TargetFields({
  type,
  value,
  onChange,
  apps,
  rules,
  bindings,
  taken,
  later,
  any,
  onAny,
}: {
  type: PolicyType
  value: Target
  onChange: (value: Target) => void
  apps: readonly AppRow[]
  rules: readonly NotificationRule[]
  bindings: readonly Binding[]
  /** `target:ref` of the places this policy already applies to. */
  taken: ReadonlySet<string>
  later: boolean
  any: boolean
  onAny: (any: boolean) => void
}) {
  const [typed, setTyped] = useState(false)
  const places = placesFor(type).filter((place) => !((place === 'login' || place === 'password_entry') && taken.has(`${place}:`)))
  const options = [...places, ...(later ? (['none'] as const) : [])]
  const choices = appChoices(apps)
  const chosenRule = value.rule === NEW ? null : rules.find((rule) => rule.id === value.rule)
  const conditions = chosenRule ? rulesOf(bindings, chosenRule.id) : []
  const note = choices.find((choice) => choice.subject === value.app)?.note

  return (
    <>
      {options.length > 1 ? (
        <Choices
          id="policy-target"
          legend="적용할 곳"
          value={value.target}
          options={options.map((place) => ({ value: place, ...CHOICE[place]! }))}
          onChange={(target) => onChange({ ...value, target: target as Target['target'] })}
        />
      ) : options[0] && options[0] !== 'notification_rule' ? (
        <p className="text-[13px] text-ink-2">{CHOICE[options[0]]!.title} 검사해요.</p>
      ) : null}

      {value.target === 'application' ? (
        <Field>
          <FieldLabel htmlFor="policy-app">앱</FieldLabel>
          <Select
            value={typed ? TYPED : value.app}
            onValueChange={(app) => {
              setTyped(app === TYPED)
              onChange({ ...value, app: app === TYPED ? '' : app })
            }}
          >
            <SelectTrigger id="policy-app" className="w-full">
              <SelectValue placeholder="앱 고르기" />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {choices.map((choice) => (
                  <SelectItem key={choice.subject} value={choice.subject} disabled={choice.blocked || taken.has(`application:${choice.subject}`)}>
                    {choice.name}
                    {taken.has(`application:${choice.subject}`) ? ' (적용 중)' : choice.blocked ? ' (고를 수 없음)' : ''}
                  </SelectItem>
                ))}
                <SelectItem value={TYPED}>식별 값 직접 입력</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
          {typed ? (
            <Input
              aria-label="앱 식별 값"
              autoComplete="off"
              spellCheck={false}
              className="font-mono"
              placeholder="oidc:클라이언트-ID"
              value={value.app}
              onChange={(event) => onChange({ ...value, app: event.target.value.trim() })}
            />
          ) : null}
          {note ? <FieldDescription>{note}</FieldDescription> : null}
        </Field>
      ) : null}

      {value.target === 'notification_rule' ? (
        <>
          {rules.length ? (
            <Field>
              <FieldLabel htmlFor="policy-rule">받는 곳</FieldLabel>
              <Select value={value.rule} onValueChange={(rule) => onChange({ ...value, rule })}>
                <SelectTrigger id="policy-rule" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {rules.map((rule) => (
                      <SelectItem key={rule.id} value={rule.id} disabled={taken.has(`notification_rule:${rule.id}`)}>
                        {destinations(rule.transports)}
                        {taken.has(`notification_rule:${rule.id}`) ? ' (적용 중)' : ''}
                      </SelectItem>
                    ))}
                    <SelectItem value={NEW}>새 주소 입력</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          ) : null}
          {value.rule === NEW ? (
            <Field>
              <FieldLabel htmlFor="policy-address">{rules.length ? '새 주소' : '받는 곳'}</FieldLabel>
              <Input
                id="policy-address"
                autoComplete="off"
                spellCheck={false}
                placeholder="security@example.com 또는 https://…"
                value={value.address}
                onChange={(event) => onChange({ ...value, address: event.target.value })}
              />
              <FieldDescription>이메일 주소나 웹훅 주소를 입력해요.</FieldDescription>
            </Field>
          ) : null}
          {conditions.length ? (
            <Choices
              id="policy-rule-mode"
              legend={`이 알림에는 이미 조건이 있어요: ${conditions.map((binding) => binding.policyName ?? '조건').join(', ')}`}
              value={any ? 'any' : 'all'}
              options={[
                { value: 'any', title: '하나라도 맞으면 알려요' },
                { value: 'all', title: '모두 맞을 때만 알려요' },
              ]}
              onChange={(mode) => onAny(mode === 'any')}
            />
          ) : null}
        </>
      ) : null}
    </>
  )
}
