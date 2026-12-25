import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { ChevronRightIcon, LaptopIcon, MonitorIcon, MonitorSmartphoneIcon, ShieldCheckIcon, SmartphoneIcon, type LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ComponentProps, type ReactNode } from 'react'
import { cn } from 'cn'
import { toast } from 'sonner'
import { BackLink } from '@/components/back-link'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { PickCheckbox, PickSpacer, usePickRow } from '@/components/pick'
import { Flagged } from '@/components/country-flag'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { authClient } from '@/lib/auth-client'
import { formatDateTime, formatWhen } from '@/lib/format'
import { DevicesError } from './devices-error'
import { devicesQuery, isActiveDevice, sessionPick, trustedDevicesQuery } from './lists'
import { LinkRow, ROW_BUTTON, Rows } from './row'
import { SecurityBulkBar } from './security-bulk-bar'
import { APPS_STAY, appsText, devicesOf, deviceWarning, firstFew, kindsOf, signOutOthers, type Device, type DeviceKind, type KindKey } from './sessions'
import { securityView } from './views'

export { DevicePage } from './device-page'
export { TrustedDevicesPage } from './trusted-devices'

/** How many devices of one kind show before "더 보기". */
const SHOWN = 4

const KIND_ICON: Record<KindKey, LucideIcon> = { mac: LaptopIcon, windows: MonitorIcon, ios: SmartphoneIcon, android: SmartphoneIcon, linux: MonitorIcon, other: MonitorSmartphoneIcon }

const signInsText = (kind: DeviceKind) => (kind.signIns ? `로그인 ${kind.signIns}개` : `기기 ${kind.devices.length}대`)

/** The security page's part: a row per kind of device that is signed in, the trusted ones, and the way to all. */
export function DeviceRows() {
  const query = useQuery(devicesQuery)
  const trusted = useQuery(trustedDevicesQuery)
  const devices = query.data ? devicesOf(query.data) : []
  const trustedCount = trusted.data?.devices.filter(isActiveDevice).length
  return (
    <section aria-labelledby="security-devices" className="flex flex-col gap-3">
      <h2 id="security-devices" className="text-md font-semibold tracking-[-0.01em] text-ink">
        내 기기
      </h2>
      {query.error ? (
        <DevicesError query={query}>기기를 불러오지 못했어요.</DevicesError>
      ) : query.isPending ? (
        <Skeleton className="h-52 rounded-lg" />
      ) : (
        <Rows>
          {kindsOf(devices)
            .filter((kind) => kind.signIns)
            .map((kind) => (
              <LinkRow
                key={kind.key}
                icon={KIND_ICON[kind.key]}
                title={
                  <>
                    {kind.name}
                    {kind.current ? <Badge variant="success">지금 쓰는 기기</Badge> : null}
                  </>
                }
                hint={
                  <>
                    {signInsText(kind)}
                    {kind.risky ? <span className="text-warn-text"> · 확인이 필요한 기기 {kind.risky}대</span> : null}
                  </>
                }
                search={{ view: 'devices', id: kind.key }}
              />
            ))}
          <LinkRow icon={ShieldCheckIcon} title="신뢰한 기기" hint={trustedCount === undefined ? undefined : trustedCount ? `${trustedCount}대` : '아직 없어요'} search={{ view: 'trusted' }} />
          <LinkRow title="모든 기기 보기" count={`${devices.length}대`} search={{ view: 'devices' }} />
        </Rows>
      )}
    </section>
  )
}

/** Every device by kind. Each opens its own page; several can be picked and signed out together. */
export function DevicesPage() {
  const query = useQuery(devicesQuery)
  // The kind whose row was pressed on the security page: its card is brought into view.
  const wanted = securityView(useSearch({ strict: false })).id
  const kinds = query.data ? kindsOf(devicesOf(query.data)) : []
  // The server lists at most 1000 sessions and says so; `others` counts the unlisted ones too.
  const more = query.data?.more === true
  const others = query.data?.others ?? query.data?.sessions.filter((session) => !session.current).length ?? 0

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader className="pt-0" title="내 기기" description="로그인된 기기와 최근 30일 안에 쓰고 로그아웃한 기기예요." actions={others ? <SignOutOthers count={others} more={more && query.data?.others === undefined} /> : undefined} />
      </div>
      {query.error ? (
        <DevicesError query={query}>기기를 불러오지 못했어요.</DevicesError>
      ) : query.isPending ? (
        <Skeleton className="h-64 rounded-lg" />
      ) : (
        <>
          <div data-pick-scope="devices" className="flex flex-col gap-4">
            {kinds.map((kind, index) => (
              <KindCard key={kind.key} kind={kind} wanted={index > 0 && kind.key === wanted} />
            ))}
          </div>
          {more ? <p className="text-[13px] break-keep text-ink-3">최근에 시작한 로그인 {query.data?.sessions.length}개까지만 보여요. ‘다른 기기 모두 로그아웃’은 보이지 않는 것까지 끝내요.</p> : null}
          <SignOutEverywhere />
          <SecurityBulkBar />
        </>
      )}
    </div>
  )
}

function KindCard({ kind, wanted }: { kind: DeviceKind; wanted: boolean }) {
  const [all, setAll] = useState(false)
  const card = useRef<HTMLElement>(null)
  useEffect(() => {
    if (wanted) card.current?.scrollIntoView({ block: 'start' })
  }, [wanted])
  const Icon = KIND_ICON[kind.key]
  const few = firstFew(kind.devices, SHOWN)
  const shown = all ? kind.devices : few
  return (
    <section ref={card} aria-labelledby={`kind-${kind.key}`} className="grid scroll-mt-20 overflow-hidden rounded-lg border sm:grid-cols-[12rem_minmax(0,1fr)]">
      <div className="flex items-start gap-3 px-4 py-3 max-sm:border-b">
        <Icon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-ink-2" />
        <div className="flex min-w-0 flex-col max-sm:flex-1 max-sm:flex-row max-sm:items-baseline max-sm:justify-between max-sm:gap-3">
          <h2 id={`kind-${kind.key}`} className="text-sm font-semibold text-ink">
            {kind.name}
          </h2>
          <span className="text-[13px] text-ink-2 tabular-nums">{signInsText(kind)}</span>
        </div>
      </div>
      <div className="flex min-w-0 flex-col sm:border-l">
        <ul className="flex flex-col divide-y">
          {shown.map((device) =>
            device.group && !device.current ? <PickDeviceRow key={device.group.key} device={device} pickId={sessionPick(device.group.key)} /> : <DeviceRow key={device.id} device={device} pick={<PickSpacer />} />,
          )}
        </ul>
        {few.length < kind.devices.length ? (
          <div className="border-t py-1.5 pl-[33px]">
            <Button variant="ghost" size="sm" className={ROW_BUTTON} aria-expanded={all} onClick={() => setAll(!all)}>
              {all ? '접기' : `${kind.devices.length - few.length}대 더 보기`}
            </Button>
          </div>
        ) : null}
      </div>
    </section>
  )
}

function PickDeviceRow({ device, pickId }: { device: Device; pickId: string }) {
  const row = usePickRow(pickId)
  return <DeviceRow device={device} row={row} pick={<PickCheckbox id={pickId} label={`${device.name} ${device.place}`} />} />
}

/** One device: the whole row beside its checkbox opens the device's page. */
function DeviceRow({ device, pick, row }: { device: Device; pick: ReactNode; row?: ComponentProps<'li'> }) {
  const warning = deviceWarning(device)
  const signIns = device.group?.sessions.length ?? 0
  const when = device.current ? '접속 중' : device.group ? formatWhen(device.lastAt) : `${formatWhen(device.lastAt)} 로그인`
  // Two of the same name at the same place: the address and the first sign-in tell them apart.
  const apart = device.twin ? [device.newest.ipAddress, `처음 로그인 ${formatWhen(device.firstSeenAt)}`].filter(Boolean).join(' · ') : null
  return (
    <li {...row} className="flex hover:bg-surface-2">
      <span data-pick-cell="" className="box-content flex w-[18px] shrink-0 items-center justify-center pl-4">
        {pick}
      </span>
      <Link
        to="/security"
        search={{ view: 'device', id: device.id } as never}
        className="flex min-h-13 min-w-0 flex-1 items-center gap-3 py-3 pr-4 pl-3 outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color)"
      >
        <span className="flex min-w-0 flex-1 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium text-ink">
            {device.name}
            {device.current ? <Badge variant="success">지금 쓰는 기기</Badge> : null}
            {device.trusted ? <Badge variant="outline">신뢰함</Badge> : null}
            {device.group ? null : <Badge variant="outline">로그아웃됨</Badge>}
            {signIns > 1 ? <span className="text-[13px] font-normal text-ink-3">로그인 {signIns}개</span> : null}
          </span>
          <span className="text-[13px] break-keep wrap-anywhere text-ink-2" title={formatDateTime(device.lastAt)}>
            <Flagged code={device.newest.location?.country}>{device.place || '위치 알 수 없음'}</Flagged> · {when}
            {apart ? ` · ${apart}` : null}
          </span>
          {device.apps.length ? <span className="truncate text-[13px] text-ink-2">{appsText(device.apps)}</span> : null}
          {warning ? <span className={cn('text-[13px] break-keep', warning.tone === 'danger' ? 'text-danger-text' : 'text-warn-text')}>{warning.text}</span> : null}
        </span>
        <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
      </Link>
    </li>
  )
}

/** Ends every sign-in but this one, also those the list is too short to show. */
export function SignOutOthers({ count, more, variant = 'outline' }: { count: number; more: boolean; variant?: 'outline' | 'default' }) {
  const queryClient = useQueryClient()
  const [asking, setAsking] = useState(false)
  const revoke = useMutation({
    mutationFn: () =>
      signOutOthers(
        async () => {
          const result = await authClient.revokeOtherSessions()
          if (result.error) throw new Error(result.error.message ?? 'revoke failed')
        },
        async () => {
          const data = await queryClient.fetchQuery({ ...devicesQuery, staleTime: 0 })
          return data.others ?? data.sessions.filter((entry) => !entry.current).length
        },
        // One round ends at most 100; the unlisted ones are counted, so there are enough rounds for all.
        Math.max(5, Math.ceil(count / 100) + 1),
      ),
    onSuccess: (left) => {
      if (left) toast.warning(`다른 로그인 ${left}개는 남아 있어요. 다시 시도하세요.`)
      else toast.success('다른 기기에서 모두 로그아웃했어요.')
    },
    onError: () => toast.error('다른 기기에서 로그아웃하지 못했어요.'),
    onSettled: () => {
      setAsking(false)
      return queryClient.invalidateQueries({ queryKey: devicesQuery.queryKey })
    },
  })
  return (
    <>
      <Button variant={variant} className={ROW_BUTTON} disabled={revoke.isPending} onClick={() => setAsking(true)}>
        {revoke.isPending ? <Spinner data-icon="inline-start" /> : null}
        다른 기기 모두 로그아웃
      </Button>
      <ConfirmDialog
        open={asking}
        title="다른 기기에서 모두 로그아웃할까요?"
        description={`지금 쓰는 이 기기만 남고, 다른 기기는 모두 다시 로그인해야 해요. ${APPS_STAY}`}
        details={[{ label: '다른 로그인', value: `${count}개${more ? ' 이상' : ''}` }]}
        confirmLabel="모두 로그아웃"
        pending={revoke.isPending}
        onConfirm={() => revoke.mutate()}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}

/** Ends every sign-in, this one too: for when the password may be known to somebody else. */
function SignOutEverywhere() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [asking, setAsking] = useState(false)
  const endAll = useMutation({
    mutationFn: async () => {
      const result = await authClient.revokeSessions()
      if (result.error) throw new Error('failed')
    },
    onSuccess: async () => {
      queryClient.clear()
      toast.success('모든 기기에서 로그아웃했어요.')
      await navigate({ to: '/login', replace: true })
    },
    onError: () => {
      toast.error('로그아웃하지 못했어요.')
      setAsking(false)
    },
  })
  return (
    <>
      <div className="flex items-center gap-3 rounded-lg border px-4 py-3">
        <div className="flex min-w-0 flex-1 flex-col">
          <h2 className="text-sm font-medium text-ink">모든 기기에서 로그아웃</h2>
          <p className="text-[13px] break-keep text-ink-2">지금 쓰는 이 기기도 로그아웃돼요.</p>
        </div>
        <Button variant="destructive-ghost" size="sm" className={ROW_BUTTON} aria-label="모든 기기에서 로그아웃" onClick={() => setAsking(true)}>
          로그아웃
        </Button>
      </div>
      <ConfirmDialog
        open={asking}
        title="모든 기기에서 로그아웃할까요?"
        description="이 기기를 포함해 로그인해 둔 모든 기기에서 로그아웃되고, 다시 로그인해야 해요. 비밀번호가 새어 나갔다면 비밀번호도 바꾸세요."
        confirmLabel="로그아웃"
        pending={endAll.isPending}
        onConfirm={() => endAll.mutate()}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}
