import { useQuery } from '@tanstack/react-query'
import { MonitorSmartphoneIcon } from 'lucide-react'
import { useState } from 'react'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { PickCheckbox, usePickRow } from '@/components/pick'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDateTime, formatDay } from '@/lib/format'
import { DevicesError } from './devices-error'
import { devicePick, isActiveDevice, TRUST_NOTES, trustedDevicesQuery, type TrustedDevice } from './lists'
import { RevokeDialog, type RevokeTarget } from './revoke-trust-dialog'
import { ROW_BUTTON, Rows } from './row'
import { TrustedBulkBar } from './security-bulk-bar'
import { deviceName } from './sessions'

/** The browsers that skip the second factor, what that means, and taking it back (the server asks for the password). */
export function TrustedDevicesPage() {
  const trusted = useQuery(trustedDevicesQuery)
  const [target, setTarget] = useState<RevokeTarget | null>(null)
  const active = trusted.data?.devices.filter(isActiveDevice) ?? []

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader
          className="pt-0"
          title="신뢰한 기기"
          description="로그인할 때 추가 인증을 건너뛰는 기기예요."
          actions={
            active.length > 1 ? (
              <Button variant="destructive-ghost" className={ROW_BUTTON} onClick={() => setTarget({ ids: null, label: '모든 기기' })}>
                모두 해제
              </Button>
            ) : undefined
          }
        />
      </div>
      {trusted.error ? (
        <DevicesError query={trusted}>신뢰한 기기를 불러오지 못했어요.</DevicesError>
      ) : trusted.isPending ? (
        <Skeleton className="h-32 rounded-lg" />
      ) : active.length === 0 ? (
        <p className="rounded-lg border px-4 py-3 text-[13px] break-keep text-ink-2">아직 없어요. 로그인할 때나 기기의 페이지에서 신뢰할 수 있어요.</p>
      ) : (
        <Rows data-pick-scope="trusted-devices">
          {active.map((device) => (
            <TrustedRow key={device.id} device={device} onRevoke={() => setTarget({ ids: [device.id], label: deviceName(device.label || '이 기기') })} />
          ))}
        </Rows>
      )}
      <section aria-labelledby="trust-notes" className="flex flex-col gap-3">
        <h2 id="trust-notes" className="text-md font-semibold tracking-[-0.01em] text-ink">
          신뢰하면 달라지는 것
        </h2>
        <ul className="flex list-disc flex-col gap-1.5 pl-5 text-[13px] break-keep text-ink-2 marker:text-ink-3">
          {TRUST_NOTES.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      </section>
      <RevokeDialog target={target} onClose={() => setTarget(null)} />
      <TrustedBulkBar />
    </div>
  )
}

function TrustedRow({ device, onRevoke }: { device: TrustedDevice; onRevoke: () => void }) {
  const name = deviceName(device.label || '이름 없는 기기')
  const pick = usePickRow(devicePick(device.id))
  return (
    <li {...pick} className="flex items-center gap-3 px-4 py-2.5">
      <span data-pick-cell="" className="flex w-[18px] shrink-0 justify-center">
        <PickCheckbox id={devicePick(device.id)} label={name} />
      </span>
      <MonitorSmartphoneIcon aria-hidden="true" className="size-4 shrink-0 text-ink-2 max-sm:hidden" />
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="text-sm font-medium wrap-anywhere text-ink">{name}</span>
        <span className="text-[13px] break-keep text-ink-2" title={`마지막 사용 ${formatDateTime(device.last_seen_at)}, ${formatDateTime(device.expires_at)}까지`}>
          <span className="whitespace-nowrap">{formatDay(device.last_seen_at)} 마지막 사용 ·</span> <span className="whitespace-nowrap">{formatDay(device.expires_at)}까지</span>
        </span>
      </div>
      <Button variant="ghost" size="sm" className={ROW_BUTTON} aria-label={`${name} 신뢰 해제`} onClick={onRevoke}>
        해제
      </Button>
    </li>
  )
}
