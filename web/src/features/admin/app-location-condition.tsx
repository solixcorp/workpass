import { Link } from '@tanstack/react-router'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldContent, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Switch } from '@/components/ui/switch'
import type { Place } from '@/features/location/types'

export type PlaceRule = { placeIds: string[]; mode: 'enforce' | 'observe' }
export type PlaceDraft = PlaceRule & { enabled: boolean }

export function AppLocationCondition({ places, draft, onChange, problem, busy }: {
  places: Place[]
  draft: PlaceDraft
  onChange: (draft: PlaceDraft) => void
  problem: string | null
  busy: boolean
}) {
  return (
    <FieldSet disabled={busy} className="gap-3">
      {/* Laid out like the form's other switches: the name and one line on the left, the switch on the right. */}
      <Field orientation="horizontal">
        <span className="flex min-w-0 flex-1 flex-col gap-0.5">
          <FieldLabel htmlFor="app-location-enabled">정한 장소에서만 열기</FieldLabel>
          <FieldDescription>
            {places.length ? (
              '고른 장소에 있을 때만 이 앱을 열 수 있어요.'
            ) : (
              <>
                등록된 장소가 없어요. <Link to="/admin/locations" className="underline underline-offset-3">로그인 위치에서 장소를 추가해 주세요.</Link>
              </>
            )}
          </FieldDescription>
        </span>
        <Switch id="app-location-enabled" checked={draft.enabled} disabled={busy || (!draft.enabled && !places.length)} onCheckedChange={(enabled) => onChange({ ...draft, enabled })} />
      </Field>
      {draft.enabled ? (
        <>
          {places.length > 0 ? (
            <FieldSet className="gap-2" data-invalid={problem ? true : undefined} aria-invalid={problem ? true : undefined}>
              <FieldLegend variant="label">허용할 장소</FieldLegend>
              <FieldGroup className="gap-2.5">
                {places.map((place) => (
                  <Field key={place.id} orientation="horizontal">
                    <Checkbox
                      id={`app-location-${place.id}`}
                      checked={draft.placeIds.includes(place.id)}
                      onCheckedChange={(checked) => onChange({ ...draft, placeIds: checked === true
                        ? [...draft.placeIds, place.id]
                        : draft.placeIds.filter((id) => id !== place.id) })}
                    />
                    <FieldLabel htmlFor={`app-location-${place.id}`} className="min-w-0 break-keep [overflow-wrap:anywhere]">
                      <span>
                        {place.name}
                        {place.enabled ? null : <span className="ml-1.5 font-normal text-ink-3">꺼져 있어요</span>}
                      </span>
                    </FieldLabel>
                  </Field>
                ))}
              </FieldGroup>
            </FieldSet>
          ) : null}
          {problem ? <FieldError>{problem}</FieldError> : null}
          <FieldSet className="gap-2">
            <FieldLegend variant="label">장소 밖에서 열면</FieldLegend>
            <RadioGroup aria-label="장소 밖에서 열면" value={draft.mode} onValueChange={(mode: PlaceRule['mode']) => onChange({ ...draft, mode })}>
              <Field orientation="horizontal" className="items-start">
                <RadioGroupItem id="app-location-block" value="enforce" className="mt-0.5" />
                <FieldContent className="gap-0.5">
                  <FieldLabel htmlFor="app-location-block">막기</FieldLabel>
                  <FieldDescription>장소 밖에서는 이 앱을 열 수 없어요.</FieldDescription>
                </FieldContent>
              </Field>
              <Field orientation="horizontal" className="items-start">
                <RadioGroupItem id="app-location-record" value="observe" className="mt-0.5" />
                <FieldContent className="gap-0.5">
                  <FieldLabel htmlFor="app-location-record">기록만</FieldLabel>
                  <FieldDescription>막지 않고, 장소 밖에서 연 것을 감사 로그에 남겨요.</FieldDescription>
                </FieldContent>
              </Field>
            </RadioGroup>
          </FieldSet>
        </>
      ) : null}
    </FieldSet>
  )
}
