import { useMutation } from '@tanstack/react-query'
import { ChevronDownIcon, CrosshairIcon } from 'lucide-react'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { currentPosition, positionFailureMessage } from '@/lib/location'
import { coversIp, isPublicIp, parseCoordinates, placeDraft, preparePlace, RADII, rangeWarning, type PlaceBody, type PlaceDraft, type PlaceField } from './rules'
import type { Place } from './types'
import { savePlace, useRefreshLocation } from './use-location'

const OTHER = 'other'

/** One place: its name, where it is and how far it reaches, and the company's own network there. */
export function PlaceForm({ place, ip, onTouched, onClose }: { place: Place | null; ip?: string | null; onTouched: (touched: boolean) => void; onClose: () => void }) {
  const refresh = useRefreshLocation()
  const [draft, setDraft] = useState(() => placeDraft(place))
  const [problem, setProblem] = useState<{ field: PlaceField; text: string } | null>(null)
  const [typedRadius, setTypedRadius] = useState(() => !RADII.some((radius) => radius.value === placeDraft(place).radiusM))
  const [asns, setAsns] = useState(Boolean(place?.allowedAsns?.length))
  const [locating, setLocating] = useState(false)
  useEffect(() => () => onTouched(false), [onTouched])

  const save = useMutation({
    mutationFn: (body: PlaceBody) => (place ? savePlace({ ...body, id: place.id }) : apiFetch('/api/admin/location/places', { method: 'POST', body: JSON.stringify(body) })),
    onSuccess: async () => {
      toast.success(place ? '장소를 저장했어요.' : '장소를 추가했어요.')
      await refresh()
      onClose()
    },
  })

  function edit(patch: Partial<PlaceDraft>) {
    setDraft((current) => ({ ...current, ...patch }))
    setProblem(null)
    if (save.error) save.reset()
    onTouched(true)
  }
  async function locate() {
    setLocating(true)
    setProblem(null)
    try {
      const { coords } = await currentPosition()
      edit({ position: `${coords.latitude.toFixed(5)}, ${coords.longitude.toFixed(5)}` })
    } catch (error) {
      setProblem({ field: 'position', text: positionFailureMessage(error) })
    } finally {
      setLocating(false)
    }
  }
  function submit(event: FormEvent) {
    event.preventDefault()
    if (save.isPending) return
    const prepared = preparePlace(draft, place)
    setProblem(prepared.problem)
    if (!prepared.problem) return save.mutate(prepared.body)
    if (prepared.problem.field === 'asns') setAsns(true)
    document.getElementById(`place-${prepared.problem.field}`)?.focus()
  }

  const mine = isPublicIp(ip) && !coversIp(draft.cidrs, ip) ? ip : null
  const warning = rangeWarning(draft.cidrs)
  const position = parseCoordinates(draft.position)
  const control = (field: PlaceField, about: boolean) => ({
    id: `place-${field}`,
    className: 'max-sm:min-h-10',
    autoComplete: 'off',
    value: draft[field],
    'aria-invalid': problem?.field === field ? true : undefined,
    'aria-describedby': [about ? `place-${field}-about` : null, problem?.field === field ? `place-${field}-error` : null].filter(Boolean).join(' ') || undefined,
    onChange: (event: { target: { value: string } }) => edit({ [field]: event.target.value }),
  })
  const wrong = (field: PlaceField) => (problem?.field === field ? <FieldError id={`place-${field}-error`}>{problem.text}</FieldError> : null)

  return (
    <>
      <DialogHeader>
        <DialogTitle>{place ? '장소 수정' : '장소 추가'}</DialogTitle>
        <DialogDescription>이곳에서 접속하는 사람은 로그인할 수 있어요.</DialogDescription>
      </DialogHeader>
      <form id="place" noValidate onSubmit={submit}>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="place-name">이름</FieldLabel>
            <Input {...control('name', false)} maxLength={80} placeholder="예: 서울 본사" />
            {wrong('name')}
          </Field>
          <Field>
            <FieldLabel htmlFor="place-position">위치</FieldLabel>
            <div className="flex gap-2">
              <Input {...control('position', true)} className="min-w-0 flex-1 max-sm:min-h-10" placeholder="37.5665, 126.9780" />
              <Button type="button" variant="outline" className="max-sm:min-h-10" disabled={locating} onClick={() => void locate()}>
                {locating ? <Spinner data-icon="inline-start" /> : <CrosshairIcon data-icon="inline-start" />}내 위치
              </Button>
            </div>
            <FieldDescription id="place-position-about">
              {position ? (
                <a href={`https://www.openstreetmap.org/?mlat=${position.latitude}&mlon=${position.longitude}#map=16/${position.latitude}/${position.longitude}`} target="_blank" rel="noopener noreferrer">
                  지도에서 확인
                </a>
              ) : (
                '위도와 경도예요. Google 지도에서 그곳을 오른쪽 클릭하면 복사할 수 있어요.'
              )}
            </FieldDescription>
            {wrong('position')}
          </Field>
          <Field>
            <FieldLabel htmlFor="place-reach">범위</FieldLabel>
            <div className="flex items-center gap-2">
              <Select
                value={typedRadius ? OTHER : draft.radiusM}
                onValueChange={(next) => {
                  setTypedRadius(next === OTHER)
                  if (next !== OTHER) edit({ radiusM: next })
                }}
              >
                <SelectTrigger id="place-reach" className="min-w-0 flex-1 max-sm:min-h-10">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent position="popper">
                  <SelectGroup>
                    {RADII.map((radius) => (
                      <SelectItem key={radius.value} value={radius.value}>
                        {radius.label} (반경 {radius.about})
                      </SelectItem>
                    ))}
                    <SelectItem value={OTHER}>직접 입력</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
              {typedRadius ? (
                <>
                  <Input {...control('radiusM', false)} aria-label="반경(미터)" inputMode="numeric" className="w-28 max-sm:min-h-10" />
                  <span className="text-sm text-ink-2">m</span>
                </>
              ) : null}
            </div>
            {wrong('radiusM')}
          </Field>
          <Field>
            <FieldLabel htmlFor="place-cidrs">
              회사 인터넷의 IP<span className="font-normal text-ink-3"> (선택)</span>
            </FieldLabel>
            <Input {...control('cidrs', true)} autoCapitalize="none" spellCheck={false} placeholder="203.0.113.10, 198.51.100.0/24" />
            <FieldDescription id="place-cidrs-about">이 IP로 접속하면 위치를 확인하지 않고, 2차 인증도 건너뛸 수 있어요. 회사만 쓰는 고정 IP를 넣어 주세요.</FieldDescription>
            {mine ? (
              <Button type="button" variant="outline" size="sm" className="w-fit! max-sm:min-h-10" onClick={() => edit({ cidrs: [draft.cidrs.trim().replace(/,$/, ''), mine].filter(Boolean).join(', ') })}>
                지금 내 IP 넣기 ({mine})
              </Button>
            ) : null}
            {wrong('cidrs')}
            {warning ? <Warning>{warning}</Warning> : null}
          </Field>
          {asns ? (
            <Field>
              <FieldLabel htmlFor="place-asns">
                회사 통신망 번호<span className="font-normal text-ink-3"> ASN (선택)</span>
              </FieldLabel>
              <Input {...control('asns', true)} autoCapitalize="none" spellCheck={false} placeholder="AS64496" />
              <FieldDescription id="place-asns-about">회사가 자기 번호를 가진 때만 써요. 사무실은 위의 IP로 등록하는 게 맞아요.</FieldDescription>
              {wrong('asns')}
              <Warning>KT, SK, LG 같은 통신사의 번호를 넣으면 그 통신사를 쓰는 모든 사람이 회사 안에 있는 것으로 여겨져요.</Warning>
            </Field>
          ) : (
            <Button type="button" variant="ghost" size="sm" className="-ml-2.5 self-start text-ink-2 max-sm:min-h-10" onClick={() => setAsns(true)}>
              <ChevronDownIcon data-icon="inline-start" />
              통신망 번호(ASN)로 등록
            </Button>
          )}
        </FieldGroup>
      </form>
      {save.error ? (
        <Alert variant="destructive">
          <AlertDescription>{koreanText(save.error, '저장하지 못했어요. 잠시 후 다시 시도하세요.')}</AlertDescription>
        </Alert>
      ) : null}
      <DialogFooter>
        <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button type="submit" form="place" aria-disabled={save.isPending || undefined}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          {place ? '저장' : '추가'}
        </Button>
      </DialogFooter>
    </>
  )
}

function Warning({ children }: { children: ReactNode }) {
  return (
    <Alert variant="warning">
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  )
}
