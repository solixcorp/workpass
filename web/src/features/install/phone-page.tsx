import { useQuery } from '@tanstack/react-query'
import { useState, useSyncExternalStore } from 'react'
import { Button } from '@/components/ui/button'
import { thisBrowser } from '@/lib/approval-place'
import { loginConfigQuery } from '@/lib/fingerprint'
import { installOffered, installSteps, justInstalled, promptInstall, subscribeInstall } from '@/lib/install'
import { openLink } from '@/lib/open-in-browser'
import { holdPairing, heldPairing, takePairingFragment } from '@/lib/pairing/qr-link'
import { RegisterHere } from './phone-register'

export const PHONE_PATH = '/phone'

/**
 * What the QR code on the computer opens in the phone's browser. Registering goes on in the installed app, so this
 * asks for no sign-in and only says how to get there. No link or button opens a home screen app on an iPhone, so the
 * icon to look for is shown instead.
 */
export function PhonePage() {
  const [here] = useState(() => thisBrowser())
  const organization = useQuery(loginConfigQuery).data?.organization.name
  const offered = useSyncExternalStore(subscribeInstall, installOffered)
  const installed = useSyncExternalStore(subscribeInstall, justInstalled)
  const ios = here.os === 'ios' || here.os === 'ipados'
  // The QR code of a pairing in QR mode carries `#pair=`. An Android browser can finish it; anywhere else it is only told where to scan.
  const [scanned] = useState(() => takePairingFragment() !== null)
  const [pair, setPair] = useState(() => {
    if (here.os !== 'android' || here.inApp) return null
    const found = takePairingFragment()
    if (found) holdPairing(found)
    return found ?? heldPairing()
  })
  const elsewhere = here.inApp ? openLink(here.os, ios ? 'safari' : 'chrome', window.location.origin, 'phone') : null
  return (
    <main className="mx-auto flex min-h-svh w-full max-w-md flex-col px-6 pt-14 pb-10 break-keep">
      <div className="flex flex-col items-center gap-5 text-center">
        <img src="/icon-192.png" alt="" className="size-24 rounded-[22%] border" />
        {pair ? null : (
          <div className="flex flex-col gap-2">
            <h1 className="text-[24px] leading-[1.35] font-semibold tracking-[-0.02em] text-balance text-ink">
              {scanned ? 'WorkPass 앱에서 QR 코드를 스캔하세요' : '홈 화면에서 WorkPass를 여세요'}
            </h1>
            <p className="text-[15px] leading-[1.6] text-pretty text-ink-2">
              {installed ? '설치했어요. ' : '앱이 이미 있으면 다시 설치하지 않아도 돼요. '}
              {scanned
                ? '위 아이콘을 홈 화면에서 눌러 열고 ‘QR 코드 스캔’을 누른 뒤, 컴퓨터 화면의 같은 QR 코드를 한 번 더 비춰 주세요.'
                : '위 아이콘을 홈 화면에서 찾아 누르면 등록이 바로 이어져요.'}
            </p>
          </div>
        )}
      </div>
      {pair ? <div className="mt-8"><RegisterHere pair={pair} onGiveUp={() => setPair(null)} /></div> : null}
      {installed || pair ? null : (
        <section aria-labelledby="phone-install" className="mt-10 flex flex-col gap-4 border-t pt-8">
          <h2 id="phone-install" className="text-[17px] font-semibold tracking-[-0.01em] text-ink">앱이 없다면 설치하세요</h2>
          {offered ? <Button size="lg" className="w-full" onClick={() => void promptInstall()}>설치</Button> : (
            <ol className="flex flex-col gap-3 text-[15px] leading-[1.55] text-pretty text-ink-2">
              {[...installSteps(here, navigator.userAgent), ...(here.inApp ? [] : [`앱을 열고 ${organization ? `${organization} 계정` : '컴퓨터와 같은 계정'}으로 로그인하세요.`])].map((step, index) => (
                <li key={step} className="flex gap-3">
                  <span aria-hidden="true" className="mt-px flex size-6 shrink-0 items-center justify-center rounded-full bg-tint text-[12px] font-semibold text-ink">{index + 1}</span>
                  <span>{step}</span>
                </li>
              ))}
            </ol>
          )}
          {elsewhere ? <Button size="lg" variant="outline" className="w-full" asChild><a href={elsewhere}>{ios ? 'Safari' : 'Chrome'}에서 열기</a></Button> : null}
        </section>
      )}
    </main>
  )
}
