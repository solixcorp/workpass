import { useId } from 'react'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import type { MfaMethod } from './app-access'

export function MfaMethodsField({ methods, value = [], onChange }: {
  methods: MfaMethod[]
  value?: string[]
  onChange: (methods: string[]) => void
}) {
  const id = useId()
  return (
    <FieldSet>
      <FieldLegend variant="label">인정할 2차 인증 방식</FieldLegend>
      <FieldDescription>고른 방식 중 하나로 인증해야 앱을 열 수 있어요. 고르지 않으면 어떤 방식이든 가능해요.</FieldDescription>
      <FieldGroup className="gap-3">
        {methods.map((method) => (
          <Field key={method.id} orientation="horizontal">
            <Checkbox
              id={`${id}-${method.id}`}
              disabled={!method.enabledGlobally && !value.includes(method.id)}
              checked={value.includes(method.id)}
              onCheckedChange={(on) => onChange(on === true ? [...value, method.id] : value.filter((item) => item !== method.id))}
            />
            <div className="min-w-0">
              <FieldLabel htmlFor={`${id}-${method.id}`}>
                {method.label}
                {!method.enabledGlobally ? <span className="text-xs font-normal text-ink-3">조직 설정에서 꺼져 있음</span> : null}
              </FieldLabel>
              {method.id === 'push' ? <FieldDescription className="mt-1 text-xs break-keep">등록한 휴대폰이나 태블릿에서 숫자를 골라 승인해요.</FieldDescription> : null}
            </div>
          </Field>
        ))}
      </FieldGroup>
      {value.length === 1 && value[0] === 'push' ? (
        <FieldDescription className="break-keep">승인 기기를 등록하지 않은 사람은 이 앱을 열 수 없어요.</FieldDescription>
      ) : null}
    </FieldSet>
  )
}
