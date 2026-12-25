import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { DownloadIcon, SmartphoneIcon } from 'lucide-react'
import { useState, useSyncExternalStore } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { thisBrowser } from '@/lib/approval-place'
import { installOffered, installSteps, justInstalled, promptInstall, snooze, snoozed, subscribeInstall } from '@/lib/install'
import { openLink } from '@/lib/open-in-browser'
import { pushDevicesQuery } from '@/lib/push-device'
import { notifySupport } from '@/lib/push-notify'
import { pairingShowing, subscribePairing } from '@/features/security/pairing/showing'

/** On a phone or tablet in a browser: asks to install WorkPass as an app, until it is or the person says later. */
export function InstallBanner() {
  const [here] = useState(() => thisBrowser())
  const [later, setLater] = useState(() => snoozed())
  const [steps, setSteps] = useState(false)
  const offered = useSyncExternalStore(subscribeInstall, installOffered)
  const installed = useSyncExternalStore(subscribeInstall, justInstalled)
  const pairing = useSyncExternalStore(subscribePairing, pairingShowing)
  if (here.kind === 'computer' || pairing) return null
  // The installed app keeps keys of its own: registering has to happen in it.
  if (here.standalone) return <RegisterBanner />
  if (later || installed) return null

  const ios = here.os === 'ios' || here.os === 'ipados'
  const elsewhere = here.inApp ? openLink(here.os, ios ? 'safari' : 'chrome', window.location.origin, 'devices') : null

  return (
    <>
      <Alert role="status">
        <DownloadIcon />
        <AlertTitle>WorkPass 앱을 설치하세요</AlertTitle>
        <AlertDescription>
          <p>홈 화면에서 바로 열고, 로그인 승인 알림을 받을 수 있어요.</p>
          <div className="mt-2 flex gap-2">
            <Button size="sm" className="max-md:min-h-10" onClick={async () => {
              if (!await promptInstall()) setSteps(true)
            }}>
              {offered ? '설치' : '설치 방법'}
            </Button>
            <Button size="sm" variant="ghost" className="max-md:min-h-10" onClick={() => {
              snooze()
              setLater(true)
            }}>
              나중에
            </Button>
          </div>
        </AlertDescription>
      </Alert>
      <Dialog open={steps} onOpenChange={setSteps}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>WorkPass 앱 설치</DialogTitle>
            <DialogDescription>{ios ? '홈 화면에 추가하면 앱처럼 열려요.' : '브라우저 메뉴에서 설치할 수 있어요.'}</DialogDescription>
          </DialogHeader>
          <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm text-pretty break-keep text-ink-2">
            {installSteps(here, navigator.userAgent).map((step) => <li key={step}>{step}</li>)}
          </ol>
          <DialogFooter>
            {elsewhere ? <Button variant="outline" asChild><a href={elsewhere}>{ios ? 'Safari' : 'Chrome'}에서 열기</a></Button> : null}
            <Button type="button" onClick={() => setSteps(false)}>확인</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

const REGISTER_LATER = 'workpass:register-later'

/** In the installed app on a phone or tablet that approves nothing yet: the way to register it. */
function RegisterBanner() {
  const [later, setLater] = useState(() => snoozed(Date.now(), REGISTER_LATER))
  const { data } = useQuery({ ...pushDevicesQuery, enabled: !later })
  if (later || !data || data.here || notifySupport() !== 'ok') return null
  return (
    <Alert role="status">
      <SmartphoneIcon />
      <AlertTitle>이 기기를 승인 기기로 등록하세요</AlertTitle>
      <AlertDescription>
        <p>등록은 컴퓨터에서 시작해요. 컴퓨터의 보안 &gt; 승인 기기에서 ‘내 기기 등록하기’를 누르세요.</p>
        <div className="mt-2 flex gap-2">
          <Button size="sm" className="max-md:min-h-10" asChild>
            <Link to="/security" search={{ view: 'push' }}>자세히 보기</Link>
          </Button>
          <Button size="sm" variant="ghost" className="max-md:min-h-10" onClick={() => {
            snooze(14, Date.now(), REGISTER_LATER)
            setLater(true)
          }}>
            나중에
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  )
}
