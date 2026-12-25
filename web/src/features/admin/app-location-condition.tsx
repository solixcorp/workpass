import { Link } from '@tanstack/react-router'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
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
      <Field orientation="horizontal">
        <FieldLabel className="flex-1" htmlFor="app-location-enabled">정한 장소에서만 열기</FieldLabel>
        <Switch id="app-location-enabled" checked={draft.enabled} disabled={busy || (!draft.enabled && !places.length)} onCheckedChange={(enabled) => onChange({ ...draft, enabled })} />
      </Field>
      {!places.length ? (
        <FieldDescription>
          등록된 장소가 없어요. <Link to="/admin/locations" className="underline">로그인 위치에서 장소 추가하기</Link>
        </FieldDescription>
      ) : null}
      {draft.enabled ? (
        <>
          {places.length > 0 ? (
            <FieldSet className="gap-2" data-invalid={problem ? true : undefined} aria-invalid={problem ? true : undefined}>
              <FieldLegend variant="label">허용할 장소</FieldLegend>
              <FieldGroup className="max-h-44 gap-2 overflow-y-auto">
                {places.map((place) => (
                  <Field key={place.id} orientation="horizontal">
                    <Checkbox
                      id={`app-location-${place.id}`}
                      checked={draft.placeIds.includes(place.id)}
                      onCheckedChange={(checked) => onChange({ ...draft, placeIds: checked === true
                        ? [...draft.placeIds, place.id]
                        : draft.placeIds.filter((id) => id !== place.id) })}
                    />
                    <FieldLabel htmlFor={`app-location-${place.id}`}>{place.name}{place.enabled ? '' : ' (꺼져 있어요)'}</FieldLabel>
                  </Field>
                ))}
              </FieldGroup>
            </FieldSet>
          ) : null}
          {problem ? <FieldError>{problem}</FieldError> : null}
          <FieldSet className="gap-2">
            <FieldLegend variant="label">장소 밖에서 열면</FieldLegend>
            <RadioGroup aria-label="장소 밖에서 열면" value={draft.mode} onValueChange={(mode: PlaceRule['mode']) => onChange({ ...draft, mode })}>
              <Field orientation="horizontal">
                <RadioGroupItem id="app-location-block" value="enforce" />
                <FieldLabel htmlFor="app-location-block">막기</FieldLabel>
              </Field>
              <Field orientation="horizontal">
                <RadioGroupItem id="app-location-record" value="observe" />
                <FieldLabel htmlFor="app-location-record">기록만</FieldLabel>
              </Field>
            </RadioGroup>
          </FieldSet>
        </>
      ) : null}
    </FieldSet>
  )
}
