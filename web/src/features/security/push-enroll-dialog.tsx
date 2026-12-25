import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { thisBrowser } from '@/lib/approval-place'
import { defaultName, whatIsRegistered } from '@/lib/enroll-text'
import { enrollThisBrowser, type PushDevice } from '@/lib/push-device'
import { notifySupport, permission, platformOf, turnOnNotifications, UNBLOCK, type TurnOn } from '@/lib/push-notify'
import type { DeviceBrowser } from '../../../../src/users/device'
import { HomeScreenSteps } from './home-screen-steps'

function enrollError(cause: unknown): string {
  if (cause instanceof ApiError && cause.status === 403 && (cause.body as { reason?: unknown } | null)?.reason === 'phone_only') return '승인 기기는 휴대폰이나 태블릿에서만 등록할 수 있어요.'
  if (cause instanceof ApiError && cause.status === 409) return '승인 기기는 10대까지 등록할 수 있어요. 쓰지 않는 기기를 먼저 해제하세요.'
  if (cause instanceof ApiError && cause.status === 403) return '본인 확인이 끝나지 않았거나 시간이 지났어요. 창을 닫고 다시 시도하세요.'
  if (cause instanceof ApiError) return '이 브라우저를 등록하지 못했어요. 잠시 후 다시 시도하세요.'
  return '이 브라우저에 승인 키를 저장하지 못했어요. 개인정보 보호 창이라면 일반 창에서 등록하세요.'
}

/** Registers this browser, then offers its notifications in the same dialog. Only a phone or tablet is taken. */
export function EnrollDialog({ notifications, clockOffset, onClose }: { notifications: { publicKey: string } | null; clockOffset: number; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [here] = useState(() => thisBrowser())
  const [label, setLabel] = useState(() => defaultName(here, '', navigator.userAgent))
  const [touched, setTouched] = useState(false)
  const [device, setDevice] = useState<PushDevice | null>(null)
  const [support] = useState(() => notifySupport())

  // Chrome on Android may say the model; it only ever fills in the name nobody has typed yet.
  useEffect(() => {
    const data = (navigator as Navigator & { userAgentData?: { getHighEntropyValues?: (hints: string[]) => Promise<{ model?: string }> } }).userAgentData
    if (here.os !== 'android' || !data?.getHighEntropyValues) return
    let live = true
    void data.getHighEntropyValues(['model']).then(({ model }) => {
      if (live && !touched && model?.trim()) setLabel(defaultName(here, model.trim().slice(0, 40), navigator.userAgent))
    }, () => undefined)
    return () => { live = false }
  }, [here, touched])

  const enroll = useMutation({
    mutationFn: () => enrollThisBrowser(label.trim()),
    onSuccess: async (enrolled) => {
      await queryClient.invalidateQueries({ queryKey: ['push'] })
      // Offered next only where notifications can arrive, or where one more step makes them possible. That step
      // says it was registered; a toast would lie over it.
      if (notifications && (support === 'ok' || support === 'home-screen')) setDevice(enrolled)
      else {
        toast.success('이 브라우저를 승인 기기로 등록했어요.')
        onClose()
      }
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (label.trim() && !enroll.isPending) enroll.mutate()
  }

  if (device && notifications) return <OfferNotifications device={device} publicKey={notifications.publicKey} clockOffset={clockOffset} support={support} browser={here.browser} onClose={onClose} />

  const computer = here.kind === 'computer'
  return (
    <Dialog open onOpenChange={(open) => !open && !enroll.isPending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>승인 기기 등록</DialogTitle>
            <DialogDescription>
              {computer ? '승인 기기는 휴대폰이나 태블릿에서만 등록할 수 있어요.' : `${whatIsRegistered(here)} 본인만 쓰는 기기에서만 등록하세요.`}
            </DialogDescription>
          </DialogHeader>
          {computer ? null : (
            <FieldGroup>
              <Field data-invalid={enroll.isError ? true : undefined}>
                <FieldLabel htmlFor="push-device-label">기기 이름</FieldLabel>
                <Input id="push-device-label" autoFocus maxLength={64} value={label}
                  onChange={(event) => { setTouched(true); setLabel(event.target.value) }} onFocus={(event) => event.target.select()} />
                <FieldDescription>예: 내 iPhone 14, 회사 태블릿</FieldDescription>
                {enroll.isError ? <FieldError>{enrollError(enroll.error)}</FieldError> : null}
              </Field>
            </FieldGroup>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={enroll.isPending} onClick={onClose}>
              {computer ? '닫기' : '취소'}
            </Button>
            {computer ? null : (
              <Button type="submit" disabled={enroll.isPending || !label.trim()}>
                {enroll.isPending ? <Spinner data-icon="inline-start" /> : null}
                등록
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** The step after registering: notifications, asked for only from the button. */
function OfferNotifications({ device, publicKey, clockOffset, support, browser, onClose }: {
  device: PushDevice; publicKey: string; clockOffset: number; support: ReturnType<typeof notifySupport>; browser: DeviceBrowser | null; onClose: () => void
}) {
  const queryClient = useQueryClient()
  // Blocked already: asking again shows nothing, so the step says where to allow them instead.
  const [answer, setAnswer] = useState<TurnOn | null>(() => (permission() === 'denied' ? 'denied' : null))
  const turnOn = useMutation({
    mutationFn: () => turnOnNotifications({ deviceId: device.id, publicKey, clockOffset }),
    onSuccess: async (result) => {
      setAnswer(result)
      if (result === 'on') {
        toast.success('알림을 켰어요.')
        await queryClient.invalidateQueries({ queryKey: ['push'] })
        onClose()
      }
    },
  })
  const home = support === 'home-screen'
  return (
    <Dialog open onOpenChange={(open) => !open && !turnOn.isPending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{home ? '알림을 받으려면 홈 화면에 추가하세요' : answer === 'denied' ? '브라우저에서 알림을 막아 뒀어요' : '알림도 켤까요?'}</DialogTitle>
          <DialogDescription>
            {home
              ? '이 브라우저를 승인 기기로 등록했어요. iPhone과 iPad에서 알림은 홈 화면에 추가한 WorkPass에서만 받을 수 있어요.'
              : answer === 'denied'
                ? `이 브라우저를 승인 기기로 등록했어요. 알림을 받으려면 먼저 허용하세요. ${UNBLOCK[platformOf(navigator.userAgent)]}`
                : device.via?.includes('sms')
                ? '이 브라우저를 승인 기기로 등록했어요. 이 휴대폰에는 문자로도 알려요. 알림을 켜 두면 WorkPass를 열지 않아도 요청이 오는 대로 알려 드려요.'
                : '이 브라우저를 승인 기기로 등록했어요. 알림을 켜 두면 WorkPass를 열지 않아도 로그인 승인 요청이 오는 대로 알려 드려요.'}
          </DialogDescription>
        </DialogHeader>
        {home ? <HomeScreenSteps browser={browser} /> : null}
        {answer === 'dismissed' ? (
          <p role="status" className="text-[13px] text-ink-2">알림을 허용하지 않았어요. 다시 누르면 또 물어봐요.</p>
        ) : turnOn.isError ? (
          <p role="alert" className="text-[13px] text-danger-text">알림을 켜지 못했어요. 나중에 보안 &gt; 승인 기기에서 다시 켜세요.</p>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={turnOn.isPending} onClick={onClose}>
            {home || answer === 'denied' ? '닫기' : '나중에'}
          </Button>
          {home || answer === 'denied' ? null : (
            <Button type="button" disabled={turnOn.isPending} onClick={() => turnOn.mutate()}>
              {turnOn.isPending ? <Spinner data-icon="inline-start" /> : null}
              알림 켜기
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
