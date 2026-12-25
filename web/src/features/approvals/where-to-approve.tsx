import { Link } from '@tanstack/react-router'
import { MonitorSmartphoneIcon } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import type { DeviceBrowser } from '../../../../src/users/device'
import { CopyButton } from '@/components/copy-button'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import type { Place, Spot } from '@/lib/approval-place'
import { browserName, deviceAndBrowser, homeScreenApp, pageAddress, type OpenPath } from '@/lib/open-in-browser'

/** What this browser is for a request: it approves, it must send the person elsewhere, or that is not known yet. */
export type Here = Place | { state: 'checking' } | { state: 'owed' } | { state: 'unknown'; retry: () => void }

const placeOf = (spot: Spot) => (spot.kind === 'home-screen' || (spot.kind !== 'open' && spot.standalone) ? homeScreenApp(spot.label) : deviceAndBrowser(spot.label, spot.browser))

function heading(spots: Spot[], computer: boolean): { title: string; text: string } {
  const [first] = spots as [Spot]
  const one = spots.length === 1
  if (computer) {
    return {
      title: '이 요청은 휴대폰이나 태블릿에서 승인할 수 있어요',
      text: one ? `${placeOf(first)}에서 WorkPass를 열고 숫자를 누르세요.` : '아래 기기 가운데 하나에서 WorkPass를 열고 숫자를 누르세요.',
    }
  }
  if (first.kind === 'open') {
    return one
      ? { title: `이 요청은 ${placeOf(first)}에서 승인할 수 있어요`, text: '그 브라우저에 승인 키가 있어요. 아래 버튼을 누르면 이 페이지가 거기서 열려요.' }
      : { title: '이 요청은 이 휴대폰의 다른 브라우저에서 승인할 수 있어요', text: '승인 키가 있는 브라우저에서 이 페이지를 여세요.' }
  }
  if (first.kind === 'home-screen') {
    return {
      title: '홈 화면의 WorkPass를 열어 승인하세요',
      text: `${first.label}의 승인 키는 홈 화면의 WorkPass에 있어요. 그 앱은 브라우저와 저장 공간이 따로라서 링크로는 열 수 없어요. 홈 화면에서 WorkPass 아이콘을 누르세요.`,
    }
  }
  if (first.kind === 'key-missing') {
    return {
      title: '이 기기에 승인 키가 없어요',
      text: '승인 기기로 등록했는데 승인 키가 남아 있지 않아요. 사이트 데이터를 지웠거나, 개인정보 보호 창이거나, 다른 프로필이면 그래요. 이 기기를 다시 등록하세요.',
    }
  }
  return {
    title: '이 요청은 다른 기기에서 승인할 수 있어요',
    text: one ? `${placeOf(first)}에서 WorkPass를 열고 숫자를 누르세요.` : '아래 기기 가운데 하나에서 WorkPass를 열고 숫자를 누르세요.',
  }
}

/**
 * Where the person can approve, when it is not here (web/src/lib/approval-place.ts), with the way there: a link
 * into the other browser on this phone, the home-screen app, registering again, or, on a computer, the page as a QR
 * code for the phone's camera. Turning a request down stays possible on this page, under each request.
 */
export function WhereToApprove({ here, path }: { here: Here; path: OpenPath }) {
  const id = useId()
  if (here.state === 'here') return null
  if (here.state === 'checking') {
    return (
      <div role="status" aria-label="어디서 승인할 수 있는지 확인하는 중">
        <Skeleton className="h-24 w-full rounded-lg" />
      </div>
    )
  }
  const box = (title: string, text: string, rest?: ReactNode) => (
    <section aria-labelledby={`${id}-title`} className="flex flex-col items-center gap-3 rounded-lg bg-tint px-4 py-5 text-center break-keep">
      <MonitorSmartphoneIcon aria-hidden="true" className="size-[22px] text-ink-2" />
      <div className="flex flex-col gap-1">
        <h2 id={`${id}-title`} className="text-md font-semibold tracking-[-0.01em] text-pretty wrap-anywhere text-ink">{title}</h2>
        <p className="text-sm text-pretty wrap-anywhere text-ink-2">{text}</p>
      </div>
      {rest}
    </section>
  )
  if (here.state === 'owed') return box('본인 확인을 먼저 마치세요', '화면 위의 안내대로 확인을 마치면 어디서 승인할 수 있는지 알려 드려요. 거절은 지금도 할 수 있어요.')
  if (here.state === 'unknown') {
    return box('이 기기로 승인할 수 있는지 확인하지 못했어요', '연결을 확인하고 다시 시도하세요. 거절은 지금도 할 수 있어요.', (
      <Button variant="outline" size="lg" onClick={here.retry}>다시 시도</Button>
    ))
  }
  if (here.state === 'none') {
    return here.computer
      ? box('승인은 휴대폰이나 태블릿에서만 할 수 있어요', '승인 기기 페이지에서 ‘내 기기 등록하기’를 누르고 휴대폰을 옆에 두면 등록할 수 있어요.', (
        <Button variant="outline" size="lg" asChild>
          <Link to="/security" search={{ view: 'push' }}>승인 기기 등록</Link>
        </Button>
      ))
      : box('이 기기를 승인 기기로 등록하세요', '등록은 컴퓨터에서 시작해요. 컴퓨터의 보안 > 승인 기기에서 ‘내 기기 등록하기’를 누르세요.', (
        <Button variant="outline" size="lg" asChild>
          <Link to="/security" search={{ view: 'push' }}>등록 방법 보기</Link>
        </Button>
      ))
  }
  const { title, text } = heading(here.spots, here.computer)
  const address = pageAddress(location.origin, path)
  const [first] = here.spots as [Spot]
  const rows = here.spots.length > 1 ? (
    <ul className="flex w-full flex-col divide-y rounded-lg border bg-background text-left">
      {here.spots.map((spot, index) => (
        <li key={index} className="flex flex-col gap-2 px-3 py-2.5">
          <span className="text-sm font-medium wrap-anywhere text-ink">{placeOf(spot)}</span>
          <SpotAction spot={spot} address={address} />
        </li>
      ))}
    </ul>
  ) : first.kind === 'home-screen' ? null : <SpotAction spot={first} address={address} />
  return box(title, text, (
    <div className="flex w-full flex-col items-center gap-3">
      {rows}
      {here.computer ? <Qr address={address} /> : null}
    </div>
  ))
}

function SpotAction({ spot, address }: { spot: Spot; address: string }) {
  if (spot.kind === 'open') return <OpenButton link={spot.link} browser={spot.browser} address={address} />
  if (spot.kind === 'key-missing') {
    return (
      <Button variant="outline" size="lg" className="w-full" asChild>
        <Link to="/security" search={{ view: 'push' }}>다시 등록하기</Link>
      </Button>
    )
  }
  if (spot.kind === 'home-screen' || spot.standalone) return <p className="text-[13px] text-ink-2">그 기기 홈 화면의 WorkPass를 열어 승인하세요.</p>
  return <p className="text-[13px] text-ink-2">그 기기에서 WorkPass를 열어 승인하세요.</p>
}

/**
 * A link into another browser. One the phone does not know does nothing, without an error: still here after two
 * seconds, the page offers the address to copy. That way is always there as well.
 */
function OpenButton({ link, browser, address }: { link: string | null; browser: DeviceBrowser | null; address: string }) {
  const [stuck, setStuck] = useState(link === null)
  const left = useRef(false)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(() => {
    const away = () => { left.current = true }
    const changed = () => { if (document.visibilityState === 'hidden') away() }
    window.addEventListener('pagehide', away)
    window.addEventListener('blur', away)
    document.addEventListener('visibilitychange', changed)
    return () => {
      window.removeEventListener('pagehide', away)
      window.removeEventListener('blur', away)
      document.removeEventListener('visibilitychange', changed)
      if (timer.current) clearTimeout(timer.current)
    }
  }, [])
  const name = browserName(browser)
  return (
    <div className="flex w-full flex-col items-center gap-2">
      {link ? (
        <Button size="lg" className="w-full" asChild>
          <a
            href={link}
            onClick={() => {
              left.current = false
              if (timer.current) clearTimeout(timer.current)
              timer.current = setTimeout(() => { if (!left.current && document.visibilityState === 'visible') setStuck(true) }, 2000)
            }}
          >
            {name}에서 열기
          </a>
        </Button>
      ) : null}
      {stuck ? (
        <div role="status" className="flex w-full flex-wrap items-center justify-center gap-x-2 gap-y-1.5 text-[13px] text-ink-2">
          <span className="text-pretty">{link ? `열리지 않으면 주소를 복사해 ${name}에 붙여 넣으세요.` : `${name} 앱을 열고 이 주소를 붙여 넣으세요.`}</span>
          <CopyButton text={address} label="주소 복사" size="sm" className="max-md:min-h-10" />
        </div>
      ) : (
        <Button type="button" variant="ghost" size="sm" className="text-ink-2 max-md:min-h-10" onClick={() => setStuck(true)}>
          주소를 복사해서 열기
        </Button>
      )}
    </div>
  )
}

/** The plain address of a page, for a phone's camera: no token and nothing of the session in it. */
function Qr({ address }: { address: string }) {
  return (
    <figure className="flex flex-col items-center gap-2">
      <div className="rounded-md border bg-white p-3">
        <QRCodeSVG value={address} size={136} aria-hidden="true" />
      </div>
      <figcaption className="text-[13px] wrap-anywhere text-ink-2">{address.replace(/^https?:\/\//, '')}</figcaption>
    </figure>
  )
}
