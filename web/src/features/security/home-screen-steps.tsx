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
      <li>홈 화면의 WorkPass를 열고 로그인한 뒤, 거기서도 이 기기를 승인 기기로 등록하고 알림을 켜세요. 홈 화면 앱은 브라우저와 따로 저장돼서 따로 등록해야 해요.</li>
      <li>지금 등록한 것은 그대로 두세요. 문자로 온 링크는 브라우저에서 열려서, 거기서 바로 승인하거나 승인할 곳으로 안내해요.</li>
    </ol>
  )
}
