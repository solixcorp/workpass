import type { ThisBrowser } from '@/lib/approval-place'
import { browserName } from '@/lib/open-in-browser'
import { browserLabel } from '@/lib/push-challenge'

/**
 * The words of registering an approval device. A page cannot learn an iPhone's model (only "iPhone"), so none is
 * made up; Chrome on Android may tell its model (`model`).
 */
export function defaultName(here: ThisBrowser, model = '', userAgent = ''): string {
  const home = here.standalone ? ' (홈 화면)' : ''
  if (here.os === 'ios') return `내 iPhone${home}`
  if (here.os === 'ipados') return `내 iPad${home}`
  if (here.os === 'android') return model ? `내 ${model}` : here.kind === 'tablet' ? '내 태블릿' : '내 휴대폰'
  return browserLabel(userAgent)
}

/**
 * What exactly becomes the approval device. On an iPhone the Safari tab and WorkPass on the home screen are two:
 * their storage is apart, a text's link opens Safari, and notifications arrive only in the home-screen app. Both
 * may be registered.
 */
export function whatIsRegistered(here: ThisBrowser): string {
  const apple = here.os === 'ios' || here.os === 'ipados'
  if (apple && here.standalone) return '홈 화면에 추가한 WorkPass를 승인 기기로 등록해요. 여기서 알림을 받을 수 있어요. 문자로 온 링크는 Safari에서 열리니, Safari에서도 따로 등록해 두면 문자로도 바로 승인할 수 있어요.'
  if (apple && here.browser === 'safari') return '이 Safari를 승인 기기로 등록해요. 문자로 온 링크가 Safari에서 열려서 바로 승인할 수 있어요. 알림은 홈 화면에 추가한 WorkPass에서만 받을 수 있어요.'
  if (apple) return `이 브라우저(${browserName(here.browser)})를 승인 기기로 등록해요. 문자로 온 링크는 기본 브라우저에서 열려요. 그 브라우저에 키가 없으면 여기로 열 수 있게 안내해요.`
  return `이 브라우저(${browserName(here.browser)})를 승인 기기로 등록해요. 다른 브라우저나 앱 안에서 열면 여기로 열 수 있게 안내해요.`
}
