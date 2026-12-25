import { useState, useSyncExternalStore, type ReactNode } from 'react'
import { BrandMark } from '@/components/brand-mark'
import { isStandalone, onComputer, thisBrowser } from '@/lib/approval-place'

/** A browser can move an open tab into the installed app's window without loading it again. */
function watchStandalone(changed: () => void) {
  const query = window.matchMedia('(display-mode: standalone)')
  query.addEventListener('change', changed)
  return () => query.removeEventListener('change', changed)
}

/** WorkPass installed as an app on a computer shows this and nothing else: no page, no request to the server. */
export function DesktopAppGate({ children }: { children: ReactNode }) {
  const standalone = useSyncExternalStore(watchStandalone, isStandalone)
  const [computer] = useState(() => onComputer(thisBrowser(), navigator.platform, navigator.maxTouchPoints))
  if (!standalone || !computer) return children
  return (
    <main className="flex min-h-svh flex-col items-center justify-center gap-4 px-6 text-center break-keep">
      <BrandMark className="size-10" />
      <h1 className="text-xl font-semibold tracking-[-0.01em] text-ink">PC에서는 WorkPass 앱을 쓸 수 없어요</h1>
      <p className="max-w-sm text-[15px] leading-[1.6] text-ink-2">
        이 창을 닫고 Chrome이나 Safari 같은 브라우저에서 <span className="font-medium text-ink">{window.location.host}</span>에 접속해 주세요.
      </p>
    </main>
  )
}
