import { LaptopIcon, SmartphoneIcon, TabletIcon } from 'lucide-react'
import { Flagged } from '@/components/country-flag'
import { IpAddress } from '@/features/network/ip-address'
import { namedPlace } from '@/features/security/sessions'
import { KNOWN_DEVICE_LABELS, ORIGIN_LABELS, placeOf, type AuditEvent } from './types'

export function AuditEventOrigin({ event }: { event: AuditEvent }) {
  const kind = event.origin?.kind ?? 'unknown'
  const name = event.origin?.name ?? (kind === 'client' ? event.origin?.id : kind === 'admin' ? event.actor?.name : null)
  return <span className="wrap-anywhere">{[ORIGIN_LABELS[kind], name].filter(Boolean).join(' ')}</span>
}

export function AuditEventDevice({ event }: { event: AuditEvent }) {
  const { client, knownDevice, unusual } = event
  const Icon = client?.kind === 'phone' ? SmartphoneIcon : client?.kind === 'tablet' ? TabletIcon : client?.kind === 'computer' ? LaptopIcon : null
  const description = [client?.browser, client?.os].filter(Boolean).join(' · ') || client?.label
  const registeredName = knownDevice?.name !== client?.label ? knownDevice?.name : null
  return (
    <div className="min-w-0 space-y-0.5 wrap-anywhere">
      <span className="flex items-start gap-1.5">
        {Icon ? <Icon aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-ink-3" /> : null}
        <span>{description ?? <span className="text-ink-3">기록 없음</span>}</span>
      </span>
      {knownDevice ? <div className="text-xs text-ink-2">{registeredName ? `${registeredName} · ` : null}{KNOWN_DEVICE_LABELS[knownDevice.kind]}</div> : null}
      {unusual?.device ? <div className="text-xs font-medium">처음 보는 기기</div> : null}
    </div>
  )
}

export function AuditEventNetwork({ event }: { event: AuditEvent }) {
  const place = event.network?.place ?? placeOf(event.client_geo)
  return (
    <div className="min-w-0 space-y-0.5 wrap-anywhere">
      {place ? <div><Flagged code={event.network?.country ?? event.client_geo?.country}>{namedPlace(place)}</Flagged></div> : null}
      {event.client_ip ? (
        <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 text-xs text-ink-2">
          <IpAddress ip={event.client_ip} />
          {event.network?.company != null ? <span>{event.network.company ? '회사 네트워크' : '외부'}</span> : null}
        </div>
      ) : !place ? <span className="text-ink-3">기록 없음</span> : null}
      {event.unusual?.address ? <div className="text-xs font-medium">처음 보는 주소</div> : null}
    </div>
  )
}
