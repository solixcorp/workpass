import type { ThisBrowser } from '@/lib/approval-place'
import { browserName } from '@/lib/open-in-browser'

/** What exactly becomes the approval device: this browser, or on an iPhone the home-screen app with storage of its own. */
export function whatIsRegistered(here: ThisBrowser): string {
  if (here.standalone) return '이 기기를 승인 기기로 등록해요.'
  return `이 기기를 승인 기기로 등록해요. 승인은 ${browserName(here.browser)}에서 해요.`
}
