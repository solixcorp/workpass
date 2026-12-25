import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { QRCodeSVG } from 'qrcode.react'
import { useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { thisBrowser } from '@/lib/approval-place'
import { toldText } from '@/lib/deliveries'
import { formatDateTime, formatDay } from '@/lib/format'
import { browserName, pageAddress } from '@/lib/open-in-browser'
import { pushDevicesQuery, revokeDevice, type PushDevice } from '@/lib/push-device'
import {
  hasSubscription, notifySupport, permission, platformOf, sendTestNotification, turnOnNotifications, UNBLOCK,
} from '@/lib/push-notify'
import { LoadError, MethodFrame, Registered } from './method-page'
import { EnrollDialog } from './push-enroll-dialog'
import { HomeScreenSteps } from './home-screen-steps'
import { useReverification } from './reverify'
import { ROW_BUTTON, RowMenu, Rows, SubRow } from './row'

const NOT_ANY_MORE = '이 기기로는 더 이상 승인할 수 없어요. 휴대폰을 등록하세요.'

/** "Safari · 문자와 알림으로 알려요"; the app installed on the device needs no browser's name. */
function howTold(device: PushDevice): string {
  if (device.usable === false) return NOT_ANY_MORE
  const where = !device.standalone && device.browser ? browserName(device.browser) : null
  const told = toldText(device.via ?? ['open'])
  return where ? `${where} · ${told}` : told
}

function testError(cause: unknown): string {
  if (cause instanceof ApiError && cause.status === 429) return '알림을 너무 자주 보냈어요. 잠시 뒤 다시 시도하세요.'
  if (cause instanceof ApiError && cause.status === 410) return '이 기기의 알림이 꺼졌어요. 그 기기에서 알림을 다시 켜세요.'
  if (cause instanceof ApiError && cause.status === 409) return '이 기기는 알림이 꺼져 있어요.'
  return '테스트 알림을 보내지 못했어요. 잠시 뒤 다시 시도하세요.'
}

/**
 * The phones and tablets that may answer a sign-in or an app's request. WorkPass opens on
 * their request by itself (approvals/waiting.ts). A computer is no approval device: on one this page says how to
 * register the phone instead.
 */
export function PushDevicesPage() {
  const queryClient = useQueryClient()
  const query = useQuery(pushDevicesQuery)
  const data = query.data
  const [browser] = useState(() => thisBrowser())
  const computer = browser.kind === 'computer'
  const [adding, setAdding] = useState(false)
  const [target, setTarget] = useState<PushDevice | null>(null)
  const reverify = useReverification()
  const navigate = useNavigate()

  // The QR code's address (`&add=1`) goes straight to registering this device.
  const offered = useRef(false)
  useEffect(() => {
    if (offered.current || !data || !new URLSearchParams(window.location.search).has('add')) return
    offered.current = true
    // Out of the address, so that going back or reloading does not open it again.
    void navigate({ to: '/security', search: { view: 'push' } as never, replace: true })
    if (computer || data.here) return
    // Where notifications cannot arrive the dialog only says what to do first: no need to prove anything for that.
    if (notifySupport() === 'ok') void reverify.ask(() => setAdding(true))
    else setAdding(true)
  }, [data, computer, navigate, reverify])

  const revoke = useMutation({
    mutationFn: (id: string) => revokeDevice(id),
    onSuccess: () => toast.success('승인 기기를 해제했어요.'),
    onError: (cause: unknown) =>
      toast.error(cause instanceof ApiError && cause.status === 403 ? '추가 인증을 마친 뒤 해제할 수 있어요.' : '승인 기기를 해제하지 못했어요.'),
    onSettled: () => {
      setTarget(null)
      return queryClient.invalidateQueries({ queryKey: ['push'] })
    },
  })
  const test = useMutation({
    mutationFn: (id: string) => sendTestNotification(id),
    onSuccess: () => toast.success('테스트 알림을 보냈어요.', { description: '몇 초 안에 그 기기에 알림이 와요.' }),
    onError: (cause) => {
      toast.error(testError(cause))
      void queryClient.invalidateQueries({ queryKey: ['push'] })
    },
  })

  const devices = data?.devices ?? []
  const list = devices.length ? (
    <Rows>
      {devices.map((device) => (
        <SubRow
          key={device.id}
          title={
            <>
              {device.label}
              {device.id === data?.here?.id ? <span className="text-ink-3"> · 이 기기</span> : null}
            </>
          }
          hint={
            <span className="flex flex-col" title={`${formatDateTime(device.createdAt)} 등록${device.lastUsedAt ? `, 마지막 승인 ${formatDateTime(device.lastUsedAt)}` : ''}`}>
              <span className={device.usable === false ? 'text-warn-text' : undefined}>{howTold(device)}</span>
              <span>{device.lastUsedAt ? `마지막 승인 ${formatDay(device.lastUsedAt)}` : `${formatDay(device.createdAt)} 등록`}</span>
            </span>
          }
          actions={
            <RowMenu label={device.label} disabled={revoke.isPending}>
              {device.push ? (
                <DropdownMenuItem disabled={test.isPending} onSelect={() => test.mutate(device.id)}>
                  테스트 알림 보내기
                </DropdownMenuItem>
              ) : null}
              <DropdownMenuItem variant="destructive" onSelect={() => setTarget(device)}>
                해제
              </DropdownMenuItem>
            </RowMenu>
          }
        />
      ))}
    </Rows>
  ) : null

  const dialogs = (
    <>
      {reverify.dialog}
      {adding ? <EnrollDialog notifications={data?.notifications ?? null} onClose={() => setAdding(false)} /> : null}
      <ConfirmDialog
        open={target !== null}
        title="이 승인 기기를 해제할까요?"
        description="해제하면 이 기기에서는 더 이상 로그인을 승인할 수 없어요. 그 기기에서 로그아웃되지는 않아요."
        details={target ? [{ label: '이름', value: target.label }, { label: '등록일', value: formatDateTime(target.createdAt) }] : []}
        confirmLabel="해제"
        pending={revoke.isPending}
        onConfirm={() => target && revoke.mutate(target.id)}
        onCancel={() => setTarget(null)}
      />
    </>
  )

  const here = data?.here ?? null
  return (
    <MethodFrame
      view="push"
      title="승인 기기"
      description="다른 곳에서 로그인할 때 휴대폰이나 태블릿에 뜨는 숫자를 눌러 확인해요."
      actions={
        // Not on a computer, and not when this browser is one of them already.
        data && !here && !computer ? (
          <Button className={ROW_BUTTON} onClick={() => void reverify.ask(() => setAdding(true))}>
            이 기기 등록
          </Button>
        ) : null
      }
    >
      {computer ? <PhoneOnly /> : null}
      {!computer && here?.usable !== false && here && data?.notifications ? (
        <ThisBrowserNotifications device={here} publicKey={data.notifications.publicKey} clockOffset={data.clockOffset} />
      ) : null}
      {data ? (
        <Registered title="등록한 기기" empty={devices.length ? null : '아직 없어요.'}>
          {list}
        </Registered>
      ) : query.error ? (
        <LoadError text="승인 기기를 불러오지 못했어요." query={query} />
      ) : (
        <Skeleton className="h-32 rounded-lg" />
      )}
      {dialogs}
    </MethodFrame>
  )
}

/** On a computer: approving happens on the phone, so this is how to get there. The QR code holds the plain address. */
function PhoneOnly() {
  const address = pageAddress(location.origin, 'devices')
  return (
    <section aria-labelledby="push-phone-only" className="flex flex-wrap items-center gap-x-6 gap-y-4 rounded-lg border px-4 py-4">
      <div className="flex min-w-0 flex-1 basis-64 flex-col gap-2 break-keep">
        <h2 id="push-phone-only" className="text-md font-semibold tracking-[-0.01em] text-ink">승인은 휴대폰이나 태블릿에서만 해요</h2>
        <ol className="flex list-decimal flex-col gap-1 pl-5 text-[13px] text-pretty text-ink-2">
          <li>휴대폰에서 WorkPass를 여세요. 휴대폰 카메라로 이 코드를 찍으면 이 페이지가 열려요.</li>
          <li>로그인한 뒤 ‘이 기기 등록’을 누르고 알림을 허용하세요.</li>
          <li>그다음부터는 로그인할 때 이 화면의 숫자를 휴대폰에서 누르면 돼요.</li>
        </ol>
      </div>
      <figure className="flex flex-col items-center gap-1.5">
        <div className="rounded-md border bg-white p-2.5">
          <QRCodeSVG value={address} size={112} aria-hidden="true" />
        </div>
        <figcaption className="text-[12px] wrap-anywhere text-ink-3">{address.replace(/^https?:\/\//, '')}</figcaption>
      </figure>
    </section>
  )
}

type Notify = 'checking' | 'on' | 'off' | 'blocked' | 'home-screen' | 'none'

/**
 * Notifications for this browser, the approval device it is: on, stopped or blocked by the browser, or not possible
 * here. A device is registered with them, so there is no switch to turn them off: removing the device does that.
 */
function ThisBrowserNotifications({ device, publicKey, clockOffset }: { device: PushDevice; publicKey: string; clockOffset: number }) {
  const queryClient = useQueryClient()
  const [support] = useState(() => notifySupport())
  const [subscribed, setSubscribed] = useState<boolean | null>(null)
  const [allowed, setAllowed] = useState(() => permission())
  useEffect(() => {
    if (support !== 'ok') return
    let live = true
    void hasSubscription().then((value) => live && setSubscribed(value))
    return () => { live = false }
  }, [support, device.push])
  const state: Notify = support !== 'ok' ? support
    : allowed === 'denied' ? 'blocked'
      : subscribed === null ? 'checking'
        : device.push && subscribed && allowed === 'granted' ? 'on' : 'off'

  const change = useMutation({
    mutationFn: () => turnOnNotifications({ deviceId: device.id, publicKey, clockOffset }),
    onSuccess: (result) => {
      setAllowed(permission())
      if (result === 'on') toast.success('알림을 켰어요.')
      else if (result === 'dismissed') toast.info('알림을 허용하지 않았어요. 다시 누르면 또 물어봐요.')
    },
    onError: () => toast.error('알림 설정을 바꾸지 못했어요. 잠시 뒤 다시 시도하세요.'),
    onSettled: async () => {
      setSubscribed(await hasSubscription())
      await queryClient.invalidateQueries({ queryKey: ['push'] })
    },
  })
  const test = useMutation({
    mutationFn: () => sendTestNotification(device.id),
    onSuccess: () => toast.success('테스트 알림을 보냈어요.', { description: '몇 초 안에 이 기기에 알림이 와요.' }),
    onError: (cause) => toast.error(testError(cause)),
  })

  const hint: Record<Notify, string> = {
    checking: '확인하는 중이에요.',
    on: '로그인 승인 요청이 오면 WorkPass를 열지 않아도 알려 드려요.',
    off: '알림이 꺼져서 승인 요청이 오지 않아요. 다시 켜세요.',
    blocked: '브라우저가 WorkPass 알림을 막고 있어서 승인 요청이 오지 않아요.',
    'home-screen': 'iPhone과 iPad에서는 홈 화면에 추가한 WorkPass에서만 알림을 받을 수 있어요.',
    none: 'WorkPass를 열면 기다리는 요청이 바로 보여요.',
  }
  const pending = change.isPending ? <Spinner data-icon="inline-start" /> : null
  return (
    <section aria-labelledby="push-notify-title" className="flex flex-col gap-3">
      <h2 id="push-notify-title" className="text-md font-semibold tracking-[-0.01em] text-ink">이 기기 알림</h2>
      <Rows>
        <SubRow
          title={state === 'on' ? '알림 켜짐' : state === 'blocked' ? '알림이 막혀 있어요' : state === 'checking' ? '알림' : state === 'off' ? '알림 꺼짐' : '여기서는 알림을 받을 수 없어요'}
          hint={hint[state]}
          actions={
            state === 'off' ? (
              // The browser asks only from this tap: nothing waits before the question.
              <Button className={ROW_BUTTON} disabled={change.isPending} onClick={() => change.mutate()}>
                {pending}알림 켜기
              </Button>
            ) : state === 'blocked' ? (
              <Button variant="outline" className={ROW_BUTTON} onClick={() => setAllowed(permission())}>
                다시 확인
              </Button>
            ) : null
          }
        />
      </Rows>
      {state === 'on' ? (
        <Button variant="outline" className="w-fit max-md:min-h-10" disabled={test.isPending} onClick={() => test.mutate()}>
          {test.isPending ? <Spinner data-icon="inline-start" /> : null}
          테스트 알림 보내기
        </Button>
      ) : null}
      {state === 'blocked' ? <p className="text-[13px] text-pretty break-keep text-ink-2">{UNBLOCK[platformOf(navigator.userAgent, navigator.maxTouchPoints > 1 && /Macintosh/.test(navigator.userAgent))]}</p> : null}
      {state === 'home-screen' ? <HomeScreenSteps here={thisBrowser()} /> : null}
    </section>
  )
}
