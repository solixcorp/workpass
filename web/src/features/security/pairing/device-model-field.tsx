import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { IPHONE_NAMES } from '../../../../../src/users/device-model'
import { UNSURE, type useDeviceModel } from './device-model'

/** Not a model: asks for the whole list, for a phone whose enlarged display looks like another's. */
const OTHERS = 'others'

export function DeviceModelField({ model, setModel, choices, setChoices, disabled }: ReturnType<typeof useDeviceModel> & { disabled?: boolean }) {
  if (choices === undefined) return <Skeleton className="h-10 w-full" aria-label="기종을 확인하고 있어요" />
  if (choices === null) {
    return (
      <dl className="grid grid-cols-[4.5rem_1fr] items-center gap-x-3 rounded-lg bg-tint px-3.5 py-3 text-[13px]">
        <dt className="text-ink-2">기기</dt>
        <dd className="font-medium wrap-anywhere text-ink">{model}</dd>
      </dl>
    )
  }
  return (
    <Field>
      <FieldLabel htmlFor="push-device-model">iPhone 기종</FieldLabel>
      <Select value={model} disabled={disabled} onValueChange={(value) => value === OTHERS ? setChoices([...IPHONE_NAMES]) : setModel(value)}>
        <SelectTrigger id="push-device-model" className="w-full"><SelectValue placeholder="기종을 고르세요" /></SelectTrigger>
        <SelectContent>
          <SelectGroup>
            {choices.map((name) => <SelectItem key={name} value={name}>{name}</SelectItem>)}
            {choices.length < IPHONE_NAMES.length ? <SelectItem value={OTHERS}>다른 기종 보기</SelectItem> : null}
            <SelectItem value={UNSURE}>잘 모르겠어요</SelectItem>
          </SelectGroup>
        </SelectContent>
      </Select>
      <FieldDescription>승인 기기 목록에 이 이름으로 보여요. iPhone 기종은 설정 &gt; 일반 &gt; 정보에서 볼 수 있어요.</FieldDescription>
    </Field>
  )
}
