import type { DeviceBrowser } from '../../../../src/users/device'

/**
 * An iPhone or iPad in a browser tab: how to add WorkPass to the home screen, where notifications can arrive.
 * Safari keeps its share button below, Chrome and the others beside the address bar.
 */
export function HomeScreenSteps({ browser }: { browser: DeviceBrowser | null }) {
  const safari = browser === 'safari'
  return (
    <ol className="flex list-decimal flex-col gap-1 pl-5 text-[13px] text-pretty break-keep text-ink-2">
      <li>{safari ? 'Safari 아래쪽의 공유 버튼을 누르세요.' : '주소창 옆의 공유 버튼을 누르세요.'}</li>
      <li>‘홈 화면에 추가’를 누르고 ‘추가’를 누르세요.</li>
      <li>홈 화면의 WorkPass를 열고 로그인하세요. 홈 화면 앱은 브라우저와 따로 저장돼서 따로 로그인해야 해요.</li>
      <li>보안 &gt; 승인 기기에서 ‘이 기기 등록’을 누르고 알림을 허용하세요.</li>
    </ol>
  )
}
