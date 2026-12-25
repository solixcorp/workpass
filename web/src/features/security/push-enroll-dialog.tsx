import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { thisBrowser } from '@/lib/approval-place'
import { iphoneChoices, pickIphone, readDevice } from '@/lib/device-hint'
import { whatIsRegistered } from '@/lib/enroll-text'
import { enrollThisBrowser } from '@/lib/push-device'
import { notifySupport, platformOf, subscribe, UNBLOCK } from '@/lib/push-notify'
import { browserVersion, deviceModel, IPHONE_NAMES } from '../../../../src/users/device-model'
import { HomeScreenSteps } from './home-screen-steps'

/** The person, or the browser, did not allow notifications: nothing was registered. */
class NotAllowed extends Error {
  readonly why: 'denied' | 'dismissed' | 'failed'
  constructor(why: NotAllowed['why']) {
    super(why)
    this.why = why
  }
}

const NOT_ALLOWED: Record<NotAllowed['why'], string> = {
  denied: `브라우저가 WorkPass 알림을 막고 있어서 등록하지 못했어요. ${UNBLOCK[platformOf(navigator.userAgent, navigator.maxTouchPoints > 1)]}`,
  dismissed: '알림을 허용해야 등록할 수 있어요. 등록을 다시 누르고 알림을 허용하세요.',
  failed: '알림을 켜지 못해서 등록하지 못했어요. 잠시 후 다시 시도하세요.',
}

function enrollError(cause: unknown): string {
  if (cause instanceof NotAllowed) return NOT_ALLOWED[cause.why]
  if (cause instanceof ApiError && (cause.body as { reason?: unknown } | null)?.reason === 'notifications_required') return NOT_ALLOWED.failed
  if (cause instanceof ApiError && (cause.body as { reason?: unknown } | null)?.reason === 'pairing_required') return '컴퓨터에서 보안 > 승인 기기를 열고 등록을 시작하세요.'
  if (cause instanceof ApiError && cause.status === 403 && (cause.body as { reason?: unknown } | null)?.reason === 'phone_only') return '승인 기기는 휴대폰이나 태블릿에서만 등록할 수 있어요.'
  if (cause instanceof ApiError && cause.status === 409) return '승인 기기는 10대까지 등록할 수 있어요. 쓰지 않는 기기를 먼저 해제하세요.'
  if (cause instanceof ApiError && cause.status === 403) return '본인 확인이 끝나지 않았거나 시간이 지났어요. 창을 닫고 다시 시도하세요.'
  if (cause instanceof ApiError) return '이 기기를 등록하지 못했어요. 잠시 후 다시 시도하세요.'
  return '이 기기에 승인 키를 저장하지 못했어요. 개인정보 보호 창이라면 일반 창에서 등록하세요.'
}

/** An iPhone whose owner does not know which: the name it has without a model. */
const UNSURE = 'iPhone'
/** Not a model: asks for the whole list, for a phone whose enlarged display looks like another's. */
const OTHERS = 'others'

/**
 * Registers this device. Requests arrive as notifications, so the one tap asks for them first and nothing is
 * registered until they are allowed. A browser that cannot get any registers nothing: an iPhone's tab is shown the way
 * to the home-screen app, which can. Only a phone or tablet is taken.
 */
export function EnrollDialog({ notifications, onClose }: { notifications: { publicKey: string } | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [here] = useState(() => thisBrowser())
  /** The model, once known. `choices`: the iPhones it can be, for its owner to pick from; null when it is no question. */
  const [model, setModel] = useState('')
  const [choices, setChoices] = useState<string[] | null>()
  const [support] = useState(() => (notifications ? notifySupport() : 'ok'))

  useEffect(() => {
    let live = true
    void readDevice().then((hint) => {
      if (!live) return
      const names = here.os === 'ios' ? iphoneChoices(hint) : []
      const asks = names.length > 1
      setChoices(asks ? names : null)
      setModel(asks ? (hint.picked && names.includes(hint.picked) ? hint.picked : '') : deviceModel(navigator.userAgent, hint))
    })
    return () => { live = false }
  }, [here])

  const browser = browserVersion(navigator.userAgent, here.browser)
  const enroll = useMutation({
    mutationFn: async () => {
      // The browser asks only while the tap is fresh: before anything that waits.
      const subscription = notifications ? await subscribe(notifications.publicKey).catch(() => 'failed' as const) : null
      if (typeof subscription === 'string') throw new NotAllowed(subscription)
      return enrollThisBrowser(model, subscription)
    },
    onSuccess: async () => {
      if (choices && model !== UNSURE) pickIphone(model)
      await queryClient.invalidateQueries({ queryKey: ['push'] })
      toast.success('이 기기를 승인 기기로 등록했어요.', notifications ? { description: '로그인 승인 요청이 이 기기에 알림으로 와요.' } : undefined)
      onClose()
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (model && !enroll.isPending) enroll.mutate()
  }

  const computer = here.kind === 'computer'
  if (!computer && support !== 'ok') {
    const home = support === 'home-screen'
    return (
      <Dialog open onOpenChange={(open) => !open && onClose()}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>{home ? '홈 화면에 먼저 추가하세요' : '이 브라우저에서는 등록할 수 없어요'}</DialogTitle>
            <DialogDescription>{home
              ? '승인 요청은 알림으로 와요. iPhone과 iPad에서는 홈 화면에 추가한 WorkPass만 알림을 받을 수 있어서, 거기서 등록해야 해요.'
              : here.os === 'ios' || here.os === 'ipados'
                ? '승인 요청은 알림으로 오는데 이 iOS에서는 알림을 받을 수 없어요. 설정 > 일반 > 소프트웨어 업데이트에서 iOS를 업데이트한 뒤 다시 등록하세요.'
                : '승인 요청은 알림으로 오는데 이 브라우저는 알림을 받을 수 없어요. Chrome이나 삼성 인터넷에서 WorkPass를 열고 등록하세요.'}</DialogDescription>
          </DialogHeader>
          {home ? <HomeScreenSteps here={here} /> : null}
          <DialogFooter>
            <Button type="button" onClick={onClose}>확인</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    )
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !enroll.isPending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>승인 기기 등록</DialogTitle>
            <DialogDescription>
              {computer ? '승인 기기는 휴대폰이나 태블릿에서만 등록할 수 있어요.' : `${whatIsRegistered(here)}${notifications ? ' 승인 요청은 알림으로 와요. 등록을 누르고 알림을 허용해야 등록돼요.' : ''} 본인만 쓰는 기기에서만 등록하세요.`}
            </DialogDescription>
          </DialogHeader>
          {computer ? null : (
            <FieldGroup>
              <dl className="grid grid-cols-[4.5rem_1fr] items-center gap-x-3 gap-y-1.5 rounded-lg bg-tint px-3.5 py-3 text-[13px]">
                {choices === null ? <><dt className="text-ink-2">기기</dt><dd className="font-medium wrap-anywhere text-ink">{model}</dd></> : null}
                <dt className="text-ink-2">브라우저</dt>
                <dd className="font-medium text-ink">{browser ? [browser.name, browser.version].filter(Boolean).join(' ') : '앱 내 브라우저'}</dd>
              </dl>
              {choices === undefined ? <Skeleton className="h-10 w-full" aria-label="기종을 확인하고 있어요" /> : choices ? (
                <Field>
                  <FieldLabel htmlFor="push-device-model">iPhone 기종</FieldLabel>
                  <Select value={model} onValueChange={(value) => value === OTHERS ? setChoices([...IPHONE_NAMES]) : setModel(value)}>
                    <SelectTrigger id="push-device-model" className="w-full"><SelectValue placeholder="기종을 고르세요" /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {choices.map((name) => <SelectItem key={name} value={name}>{name}</SelectItem>)}
                        {choices.length < IPHONE_NAMES.length ? <SelectItem value={OTHERS}>다른 기종 보기</SelectItem> : null}
                        <SelectItem value={UNSURE}>잘 모르겠어요</SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                  <FieldDescription>iPhone은 브라우저에 기종을 알려 주지 않아요. 설정 &gt; 일반 &gt; 정보에서 볼 수 있어요.</FieldDescription>
                </Field>
              ) : null}
              {enroll.isError ? <FieldError>{enrollError(enroll.error)}</FieldError> : null}
            </FieldGroup>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={enroll.isPending} onClick={onClose}>
              {computer ? '닫기' : '취소'}
            </Button>
            {computer ? null : (
              <Button type="submit" disabled={enroll.isPending || !model}>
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
