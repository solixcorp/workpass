import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CrosshairIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { currentPosition, positionFailureMessage } from '@/lib/location'
import type { Place } from './types'

function validCidr(value: string): boolean {
  const parts = value.split('/')
  if (parts.length > 2) return false
  const [address, prefix] = parts
  let bits: number
  if (address.includes(':')) {
    if (!/^[\da-f:.]+$/i.test(address)) return false
    try {
      new URL(`http://[${address}]/`)
    } catch {
      return false
    }
    bits = 128
  } else {
    const octets = address.split('.')
    if (octets.length !== 4 || octets.some((octet) => !/^(?:0|[1-9]\d{0,2})$/.test(octet) || Number(octet) > 255)) return false
    bits = 32
  }
  return prefix === undefined || (/^(?:0|[1-9]\d{0,2})$/.test(prefix) && Number(prefix) <= bits)
}

function tokens(value: string): string[] {
  return value.split(/[,\s]+/).filter(Boolean)
}

/** One allowed place: a name, a centre and a radius. */
export function PlaceDialog({ open, place, onClose }: { open: boolean; place: Place | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState(place?.name ?? '')
  const [latitude, setLatitude] = useState(place ? String(place.latitude) : '')
  const [longitude, setLongitude] = useState(place ? String(place.longitude) : '')
  const [radius, setRadius] = useState(place ? String(place.radiusM) : '500')
  const [cidrs, setCidrs] = useState((place?.allowedCidrs ?? []).join(', '))
  const [asns, setAsns] = useState((place?.allowedAsns ?? []).join(', '))
  const [failure, setFailure] = useState<string | null>(null)
  const [locating, setLocating] = useState(false)

  const save = useMutation({
    mutationFn: () =>
      apiFetch(place ? `/api/admin/location/places/${place.id}` : '/api/admin/location/places', {
        method: place ? 'PUT' : 'POST',
        body: JSON.stringify({ name, latitude: Number(latitude), longitude: Number(longitude), radiusM: Number(radius), enabled: place?.enabled ?? true, allowedCidrs: tokens(cidrs), allowedAsns: tokens(asns).map((asn) => Number(asn.replace(/^as/i, ''))) }),
      }),
    onSuccess: async () => {
      toast.success(place ? '장소를 저장했어요.' : '장소를 추가했어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'location'] })
      onClose()
    },
    onError: (error) => setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '저장하지 못했어요.'),
  })

  async function useMyPosition() {
    setLocating(true)
    setFailure(null)
    try {
      const position = await currentPosition()
      setLatitude(position.coords.latitude.toFixed(5))
      setLongitude(position.coords.longitude.toFixed(5))
    } catch (error) {
      setFailure(positionFailureMessage(error))
    } finally {
      setLocating(false)
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (!tokens(cidrs).every(validCidr)) {
      setFailure('사내 IP 대역(CIDR) 형식이 올바르지 않아요. 예: 203.0.113.0/24')
      return
    }
    if (!tokens(asns).every((asn) => /^(?:as)?[1-9]\d{0,9}$/i.test(asn) && Number(asn.replace(/^as/i, '')) <= 4_294_967_295)) {
      setFailure('ASN은 양의 정수로 입력하세요. 예: 4766')
      return
    }
    save.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>{place ? '장소 수정' : '장소 추가'}</DialogTitle>
            <DialogDescription>로그인을 허용할 곳의 중심 좌표와 반경이에요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="place-name">이름</FieldLabel>
              <Input id="place-name" value={name} maxLength={80} onChange={(event) => setName(event.target.value)} placeholder="예: 서울 본사" />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field>
                <FieldLabel htmlFor="place-lat">위도</FieldLabel>
                <Input id="place-lat" inputMode="decimal" value={latitude} onChange={(event) => setLatitude(event.target.value)} placeholder="37.5665" />
              </Field>
              <Field>
                <FieldLabel htmlFor="place-lon">경도</FieldLabel>
                <Input id="place-lon" inputMode="decimal" value={longitude} onChange={(event) => setLongitude(event.target.value)} placeholder="126.9780" />
              </Field>
            </div>
            <div>
              <Button type="button" variant="outline" size="sm" disabled={locating} onClick={useMyPosition}>
                {locating ? <Spinner data-icon="inline-start" /> : <CrosshairIcon data-icon="inline-start" />}
                내 현재 위치 넣기
              </Button>
            </div>
            <Field>
              <FieldLabel htmlFor="place-radius">반경 (미터)</FieldLabel>
              <Input id="place-radius" inputMode="numeric" value={radius} onChange={(event) => setRadius(event.target.value)} />
              <FieldDescription>50m에서 500,000m(500km)까지예요. 건물 하나는 200~500m, 도시 전체는 20,000m 안팎이에요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="place-cidrs">사내 공인 IP 대역 (CIDR, 선택)</FieldLabel>
              <Input id="place-cidrs" value={cidrs} onChange={(event) => setCidrs(event.target.value)} placeholder="예: 203.0.113.0/24, 198.51.100.10/32" />
            </Field>
            <Field>
              <FieldLabel htmlFor="place-asns">사내 네트워크 ASN (선택)</FieldLabel>
              <Input id="place-asns" value={asns} onChange={(event) => setAsns(event.target.value)} placeholder="예: 4766, AS9318" />
              <FieldDescription>등록된 사내 고정 IP 대역(CIDR)이나 ASN에서 접속하면 브라우저 위치 공유 없이 사내 신뢰망(Tier 0)으로 확인해요.</FieldDescription>
            </Field>
          </FieldGroup>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" disabled={save.isPending || !name.trim() || !latitude || !longitude}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
