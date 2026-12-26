import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ChevronDownIcon, CircleAlertIcon, CircleCheckIcon, CircleHelpIcon, LaptopIcon, MonitorIcon, MonitorSmartphoneIcon, SmartphoneIcon, type LucideIcon } from 'lucide-react'
import { useId, useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { activityDays, activityTitle, placeText, whatExactly, type ActivityRow } from '@/features/me/activity'
import { ActivityBadges } from '@/features/me/activity-parts'
import { useActivityMarks } from '@/features/me/use-activity-marks'
import { useConnectedApps } from '@/features/me/use-connected-apps'
import { formatDay, formatWhen } from '@/lib/format'
import { myActivityQuery, myProfileQuery, securityStateQuery, type MyProfile } from '@/lib/me'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { pushDevicesQuery } from '@/lib/push-device'
import {
  activityText,
  appsSummary,
  devicesText,
  flaggedText,
  isSuspicious,
  securityEvents,
  sectionStatus,
  signInState,
  sortDevices,
  unanswered,
  unansweredText,
  type CheckStatus,
  type Concern,
} from './checkup'
import { Facts } from './facts'
import { devicesQuery, isActiveDevice, trustedDevicesQuery } from './lists'
import { LoadError, NextLink } from './method-page'
import { codesBy, codesLabel, isOn, methodOf, nextLabel, stepView } from './method-state'
import { usePasskeys } from './passkey-query'
import { ROW_BUTTON, Rows } from './row'
import { deviceName, devicesOf, type Device, type KindKey } from './sessions'

type Section = {
  id: 'devices' | 'activity' | 'sign-in' | 'apps'
  title: string
  status: CheckStatus
  summary: string
  body: ReactNode
}

/** A button under a finger, on a phone or a tablet. */
const TOUCH = cn(ROW_BUTTON, 'pointer-coarse:min-h-10')

/** 보안 진단: four subjects, each with whether it needs a look, and why. It opens where it stands. */
export function CheckupPage() {
  const sections = [useDevices(), useActivity(), useSignIn(), useConnected()]
  // The first that needs a look is open once those before it are known. After that only the person moves it.
  const [first, setFirst] = useState<Section['id'] | null>()
  const [chosen, setChosen] = useState<Partial<Record<Section['id'], boolean>>>({})
  if (first === undefined) {
    const found = sections.find((section) => section.status === 'attention' || section.status === 'loading')
    if (found?.status !== 'loading') setFirst(found?.id ?? null)
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader className="pt-0" title="보안 진단" description={<span role="status">{overall(sections.map((section) => section.status))}</span>} />
      </div>
      <Rows>
        {sections.map((section) => {
          const open = chosen[section.id] ?? section.id === first
          return <CheckSection key={section.id} section={section} open={open} onToggle={() => setChosen((now) => ({ ...now, [section.id]: !open }))} />
        })}
      </Rows>
    </div>
  )
}

function overall(statuses: readonly CheckStatus[]): string {
  const attention = statuses.filter((status) => status === 'attention').length
  if (statuses.includes('loading')) return '확인하는 중이에요.'
  const unknown = statuses.includes('unknown')
  if (attention) return `확인할 항목이 ${attention}개 있어요.${unknown ? ' 일부는 불러오지 못했어요.' : ''}`
  return unknown ? '일부를 확인하지 못했어요.' : '지금 확인할 것은 없어요.'
}

const MARK: Record<CheckStatus, { icon: LucideIcon | null; className: string; label: string }> = {
  ok: { icon: CircleCheckIcon, className: 'text-ok-text', label: '문제 없음' },
  attention: { icon: CircleAlertIcon, className: 'text-warn-text', label: '확인 필요' },
  unknown: { icon: CircleHelpIcon, className: 'text-ink-3', label: '확인하지 못함' },
  loading: { icon: null, className: 'text-ink-3', label: '확인하는 중' },
}

function CheckSection({ section, open, onToggle }: { section: Section; open: boolean; onToggle: () => void }) {
  const { icon: Icon, className, label } = MARK[section.status]
  const panel = `checkup-${section.id}`
  return (
    <li className="flex flex-col">
      <h2>
        <button
          type="button"
          id={`${panel}-name`}
          aria-expanded={open}
          aria-controls={panel}
          onClick={onToggle}
          className="flex min-h-18 w-full items-center gap-3 px-4 py-3 text-left hover:bg-surface-2 focus-visible:-outline-offset-2"
        >
          <span aria-hidden="true" className={cn('flex size-5 shrink-0 items-center justify-center', className)}>
            {Icon ? <Icon className="size-5" /> : <Spinner />}
          </span>
          <span className="flex min-w-0 flex-1 flex-col gap-0.5">
            <span className="text-md font-semibold tracking-[-0.01em] text-ink">
              {section.title}
              <span className="sr-only">, {label}. </span>
            </span>
            <span className="text-[13px] font-normal break-keep wrap-anywhere text-ink-2">{section.summary}</span>
          </span>
          <ChevronDownIcon aria-hidden="true" className={cn('size-4 shrink-0 text-ink-3', open && 'rotate-180')} />
        </button>
      </h2>
      <div id={panel} role="region" aria-labelledby={`${panel}-name`} hidden={!open} className="flex flex-col gap-4 px-4 pt-1 pb-5 sm:pl-12">
        {section.body}
      </div>
    </li>
  )
}

/** The one thing to do from a section: filled when something needs a look. */
function Action({ attention, to = '/security', search = {}, children }: { attention: boolean; to?: string; search?: Record<string, string>; children: string }) {
  return (
    <Button variant={attention ? 'default' : 'outline'} className={cn('self-end max-sm:self-stretch', TOUCH)} asChild>
      <Link to={to} search={search as never}>
        {children}
      </Link>
    </Button>
  )
}

type Query = { data: unknown; error: unknown; isFetching: boolean; refetch: () => unknown }

/** What could not be read, said once, with the way to try it all again. */
function Failed({ queries, children }: { queries: readonly Query[]; children: string }) {
  const failed = queries.filter((query) => query.error)
  if (!failed.length) return null
  return <LoadError text={children} query={{ isFetching: failed.some((query) => query.isFetching), refetch: () => failed.forEach((query) => void query.refetch()) }} />
}

const Waiting = () => <Skeleton className="h-28 rounded-lg" />
const Note = ({ children }: { children: ReactNode }) => <p className="text-[13px] break-keep text-ink-2">{children}</p>

/** The few things a section lists: a name, a line about it, and what is wrong with it. */
function Items({ children }: { children: ReactNode }) {
  return <ul className="flex flex-col gap-3">{children}</ul>
}

function Item({ icon: Icon, title, hint, children }: { icon?: LucideIcon; title: ReactNode; hint: ReactNode; children?: ReactNode }) {
  return (
    <li className="flex gap-3">
      {Icon ? <Icon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-ink-2" /> : null}
      <span className="flex min-w-0 flex-col">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium wrap-anywhere text-ink">{title}</span>
        <span className="text-[13px] break-keep wrap-anywhere text-ink-2">{hint}</span>
        {children}
      </span>
    </li>
  )
}

const KIND_ICON: Record<KindKey, LucideIcon> = { mac: LaptopIcon, windows: MonitorIcon, ios: SmartphoneIcon, android: SmartphoneIcon, linux: MonitorIcon, other: MonitorSmartphoneIcon }

/** As many devices as a section names; the rest are on the devices page. */
const DEVICES_SHOWN = 4

function DeviceItem({ device, concerns = [] }: { device: Device; concerns?: readonly Concern[] }) {
  return (
    <Item
      icon={KIND_ICON[device.kind]}
      title={
        <>
          {device.name}
          {device.current ? <Badge variant="success">지금 쓰는 기기</Badge> : null}
        </>
      }
      hint={`${device.place || '위치 알 수 없음'} · ${device.current ? '접속 중' : `마지막 사용 ${formatDay(device.lastAt)}`}`}
    >
      {concerns.map((concern) => (
        <span key={concern.kind} className={cn('text-[13px] break-keep', concern.tone === 'danger' ? 'text-danger-text' : 'text-warn-text')}>
          {concern.text}
        </span>
      ))}
    </Item>
  )
}

function DeviceList({ devices }: { devices: readonly Device[] }) {
  return (
    <>
      <Items>
        {devices.slice(0, DEVICES_SHOWN).map((device) => (
          <DeviceItem key={device.id} device={device} />
        ))}
      </Items>
      {devices.length > DEVICES_SHOWN ? <Note>그 밖에 {devices.length - DEVICES_SHOWN}대가 더 있어요.</Note> : null}
    </>
  )
}

function OtherDevices({ devices }: { devices: readonly Device[] }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  return (
    <div className="flex flex-col gap-3 border-t pt-2">
      <Button variant="ghost" className={cn('-mx-2.5 justify-between text-ink', TOUCH)} aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        다른 로그인된 기기 {devices.length}대
        <ChevronDownIcon aria-hidden="true" className={cn('text-ink-3', open && 'rotate-180')} />
      </Button>
      <div id={id} hidden={!open} className="flex flex-col gap-3">
        <DeviceList devices={devices} />
      </div>
    </div>
  )
}

function useDevices(): Section {
  const sessions = useQuery(devicesQuery)
  const trusted = useQuery(trustedDevicesQuery)
  const devices = sessions.data ? devicesOf(sessions.data).filter((device) => device.group) : []
  const { flagged, rest } = sortDevices(devices)
  const attention = flagged.length > 0
  const status = sectionStatus(attention, [sessions, trusted])
  const trustedCount = trusted.data?.devices.filter(isActiveDevice).length

  return {
    id: 'devices',
    title: '내 기기',
    status,
    summary: status === 'loading' ? '기기를 확인하는 중이에요' : attention ? flaggedText(flagged) : status === 'unknown' ? (sessions.error ? '기기를 불러오지 못했어요' : '신뢰한 기기를 불러오지 못했어요') : devicesText(devices.length),
    body: (
      <>
        <Failed queries={[sessions, trusted]}>{sessions.error ? '기기를 불러오지 못했어요.' : '신뢰한 기기를 불러오지 못했어요.'}</Failed>
        {sessions.data ? (
          <>
            {attention ? (
              <>
                <Note>내 기기가 아니거나 쓰지 않는다면 로그아웃하세요.</Note>
                <Items>
                  {flagged.map(({ device, concerns }) => (
                    <DeviceItem key={device.id} device={device} concerns={concerns} />
                  ))}
                </Items>
                {rest.length ? <OtherDevices devices={rest} /> : null}
              </>
            ) : (
              <DeviceList devices={rest} />
            )}
            <Note>
              오래 쓰지 않거나 로그인한 지 오래되면 자동으로 로그아웃돼요. 신뢰한 기기와 설치한 앱은 더 오래 로그인이 유지돼요.
              {trustedCount ? ` 지금 신뢰한 기기는 ${trustedCount}대예요.` : ''}
            </Note>
            <Action attention={attention} search={flagged.length === 1 ? { view: 'device', id: flagged[0]!.device.id } : { view: 'devices' }}>
              {attention ? '기기 검토' : '내 기기 보기'}
            </Action>
          </>
        ) : sessions.error ? null : (
          <Waiting />
        )}
      </>
    ),
  }
}

/** As many lines of activity as a section shows. */
const ACTIVITY_SHOWN = 3

function ActivityItems({ rows }: { rows: readonly ActivityRow[] }) {
  const marks = useActivityMarks()
  return (
    <Items>
      {rows.slice(0, ACTIVITY_SHOWN).map(({ id, events }) => {
        const event = events[0]!
        return (
          <Item
            key={id}
            title={
              <>
                {activityTitle(event)}
                <ActivityBadges marks={marks(event)} />
              </>
            }
            hint={[whatExactly(event), formatWhen(event.at), event.device && deviceName(event.device), isSuspicious(event) && event.place && placeText(event.place), events.length > 1 && `${events.length}번`].filter(Boolean).join(' · ')}
          />
        )
      })}
    </Items>
  )
}

function useActivity(): Section {
  const activity = useQuery(myActivityQuery)
  const state = useQuery(securityStateQuery)
  // While a second factor is owed no page but 보안 opens.
  const shut = useQuery(enrollmentQuery).data?.mustEnroll
  const recent = activity.data ? securityEvents(activity.data) : null
  // Without their answers nothing is known to be unanswered.
  const waiting = activity.data && state.data ? unanswered(activity.data, state.data.confirmedActivity) : []
  const attention = waiting.length > 0
  const status = sectionStatus(attention, [activity, state])
  const latest = recent ? activityDays(recent.events).flatMap((day) => day.rows) : []

  return {
    id: 'activity',
    title: '최근 보안 활동',
    status,
    summary: status === 'loading' ? '활동을 확인하는 중이에요' : attention ? unansweredText(waiting.length) : status === 'unknown' ? (activity.error ? '활동을 불러오지 못했어요' : '확인한 활동을 불러오지 못했어요') : activityText(recent!),
    body: (
      <>
        <Failed queries={[activity, state]}>{activity.error ? '활동을 불러오지 못했어요.' : '확인한 활동을 불러오지 못했어요.'}</Failed>
        {activity.data && recent ? (
          <>
            {attention ? <Note>내가 한 것이 맞는지 알려 주세요. {activityText(recent)}이 있어요.</Note> : null}
            {attention || latest.length ? (
              <ActivityItems rows={attention ? waiting : latest} />
            ) : (
              <Note>비밀번호나 로그인 단계가 바뀌거나 의심스러운 일이 있으면 여기에 남아요.</Note>
            )}
            {shut ? (
              <Note>2차 인증을 설정하면 활동을 자세히 볼 수 있어요.</Note>
            ) : (
              <Action attention={attention} to="/activity" search={attention ? { id: waiting[0]!.id } : {}}>
                {attention ? '활동 확인하기' : '활동 모두 보기'}
              </Action>
            )}
          </>
        ) : activity.error ? null : (
          <Waiting />
        )}
      </>
    ),
  }
}

/** The second factors that are on, by name. */
function factorsText(view: EnrollmentView): string {
  if (!view.enabled) return '꺼져 있어요'
  const tokens = view.hotpTokens.filter((token) => token.verified).length
  const on = [
    isOn(view, 'totp') && '인증 앱',
    isOn(view, 'otp') && codesLabel(codesBy(view)),
    tokens > 0 && `보안 토큰 ${tokens}개`,
    methodOf(view, 'duo')?.state === 'enrolled' && 'Duo',
  ].filter(Boolean)
  return on.length ? on.join(', ') : '켜져 있어요'
}

function phoneText(profile: MyProfile): string {
  if (!profile.phoneNumber) return '등록하지 않았어요'
  return `${profile.phoneNumber} · ${profile.phoneVerified ? '확인했어요' : '확인 전이에요'}`
}

function useSignIn(): Section {
  const enrollment = useQuery(enrollmentQuery)
  const passkeys = usePasskeys()
  const push = useQuery(pushDevicesQuery)
  const state = useQuery(securityStateQuery)
  const profile = useQuery(myProfileQuery)
  const view = enrollment.data
  const count = passkeys.off ? null : (passkeys.list?.length ?? null)
  const sign = view ? signInState(view, count) : null
  const attention = sign?.tone === 'warn'
  const passkeyQuery: Query = { data: passkeys.off ? [] : (passkeys.list ?? undefined), error: passkeys.failed || null, isFetching: passkeys.fetching, refetch: passkeys.retry }
  const queries: Query[] = [enrollment, passkeyQuery, push, state, profile]
  const status = sectionStatus(attention, queries)
  const settled = queries.every((query) => query.error || query.data !== undefined)
  const failed = <span className="text-ink-3">불러오지 못했어요</span>

  return {
    id: 'sign-in',
    title: '로그인 및 복구',
    status,
    summary: status === 'loading' ? '로그인 방법을 확인하는 중이에요' : attention ? sign!.title : status === 'unknown' ? (enrollment.error ? '로그인 방법을 불러오지 못했어요' : '로그인 방법 일부를 불러오지 못했어요') : sign!.title,
    body: !settled ? (
      <Waiting />
    ) : (
      <>
        <Failed queries={queries}>로그인 방법 일부를 불러오지 못했어요.</Failed>
        {attention ? <Note>{sign!.text}</Note> : null}
        <Facts
          items={[
            { label: '2차 인증', value: view ? factorsText(view) : failed },
            ...(passkeys.off ? [] : [{ label: '패스키', value: count === null ? failed : count ? `${count}개` : '아직 없어요' }]),
            { label: '비밀번호', value: !state.data ? failed : state.data.passwordChangedAt ? `${formatDay(state.data.passwordChangedAt)} 변경` : '바꾼 기록이 없어요' },
            { label: '이메일', value: profile.data ? profile.data.email : failed },
            { label: '휴대폰', value: profile.data ? phoneText(profile.data) : failed },
            { label: '승인 기기', value: !push.data ? failed : push.data.devices.length ? `${push.data.devices.length}대` : '아직 없어요' },
            ...(view?.backupCodes.available ? [{ label: '백업 코드', value: '인증 앱에서 다시 받을 수 있어요' }] : []),
          ]}
        />
        {view && attention && sign!.next ? (
          <div className="flex flex-col self-end max-sm:self-stretch">
            <NextLink step={stepView(sign!.next, codesBy(view))} label={nextLabel(sign!.next, codesBy(view))} tone="warn" />
          </div>
        ) : (
          <Action attention={false}>로그인 방법 보기</Action>
        )}
      </>
    ),
  }
}

const APPS_SHOWN = 5

function useConnected(): Section {
  const query = useConnectedApps()
  const { apps } = query
  const status = sectionStatus(false, [query])
  return {
    id: 'apps',
    title: '연결된 앱',
    status,
    summary: status === 'loading' ? '연결된 앱을 확인하는 중이에요' : status === 'unknown' ? '연결된 앱을 불러오지 못했어요' : appsSummary(apps.length),
    body: (
      <>
        <Failed queries={[query]}>연결된 앱을 불러오지 못했어요.</Failed>
        {query.data ? (
          apps.length ? (
            <>
              <Items>
                {apps.slice(0, APPS_SHOWN).map((app) => (
                  <Item key={app.clientId} title={app.applicationName} hint={app.lastIssuedAt ? `${formatDay(app.lastIssuedAt)} 마지막 로그인` : '지금은 로그인되어 있지 않아요'} />
                ))}
              </Items>
              {apps.length > APPS_SHOWN ? <Note>그 밖에 {apps.length - APPS_SHOWN}개가 더 있어요.</Note> : null}
              <Note>더는 쓰지 않는 앱은 연결을 해제하세요.</Note>
              <Action attention={false} search={{ view: 'apps' }}>
                연결된 앱 관리
              </Action>
            </>
          ) : (
            <Note>내 계정으로 로그인하도록 허용한 앱이 없어요.</Note>
          )
        ) : query.error ? null : (
          <Waiting />
        )}
      </>
    ),
  }
}
