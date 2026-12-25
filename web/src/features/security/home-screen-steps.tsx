import type { ThisBrowser } from '@/lib/approval-place'
import { installSteps } from '@/lib/install'

/** An iPhone or iPad in a browser tab: how to add WorkPass to the home screen, where notifications can arrive. */
export function HomeScreenSteps({ here }: { here: ThisBrowser }) {
  return (
    <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm text-pretty break-keep text-ink-2">
      {installSteps(here, navigator.userAgent).map((step) => <li key={step}>{step}</li>)}
      <li>홈 화면의 WorkPass를 열고 로그인하세요. 홈 화면 앱은 브라우저와 따로 저장돼서 따로 로그인해야 해요.</li>
      <li>컴퓨터의 보안 &gt; 승인 기기에서 ‘내 기기 등록하기’를 누르고, 휴대폰과 컴퓨터 화면의 안내를 따르세요.</li>
    </ol>
  )
}
