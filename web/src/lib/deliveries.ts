import type { DeviceBrowser } from '../../../src/users/device'
import { deviceAndBrowser, homeScreenApp } from '@/lib/open-in-browser'

/**
 * How the approval devices (phones and tablets) are told of a request (src/mfa/approval-delivery.ts), in words. The
 * server lists only what it accepted for sending, and corrects the list once a provider has answered; these texts
 * claim no more.
 */

export type DeviceKind = 'phone' | 'tablet' | 'computer'
export type Via = 'sms' | 'push' | 'open'
export type Channel = Exclude<Via, 'open'>
export type Delivery = { label: string; kind: DeviceKind; browser?: DeviceBrowser | null; standalone?: boolean; via: Via[]; missed?: Channel[] }

const NAME: Record<Channel, string> = { sms: '문자', push: '알림' }
const notSent = (channel: Channel) => `${NAME[channel]}${channel === 'sms' ? '는' : '은'} 보내지 못했어요`

/** "문자, 알림" · "알림 · 문자는 보내지 못했어요" · "WorkPass를 열면 보여요": one device of the list on the sign-in screen. */
export function viaText({ via, missed = [] }: Pick<Delivery, 'via' | 'missed'>): string {
  const sent = via.filter((item): item is Channel => item !== 'open')
  const parts = sent.length ? [sent.map((item) => NAME[item]).join(', ')] : []
  for (const item of missed) parts.push(notSent(item))
  if (!sent.length) parts.push('WorkPass를 열면 보여요')
  return parts.join(' · ')
}

/** "문자와 알림으로 알려요": how a registered device is usually told, for the list of approval devices. */
export function toldText(via: readonly Via[]): string {
  const sms = via.includes('sms')
  const push = via.includes('push')
  if (sms && push) return '문자와 알림으로 알려요'
  if (push) return '알림으로 알려요'
  if (sms) return '문자로 알려요'
  return 'WorkPass를 열면 요청이 보여요'
}

/** "내 iPhone의 Safari에 문자와 알림을 보냈어요.": where one request went, for a browser that cannot approve. */
export function sentLine(delivery: Delivery): string {
  const where = delivery.standalone ? homeScreenApp(delivery.label) : deviceAndBrowser(delivery.label, delivery.browser)
  const sent = delivery.via.filter((item): item is Channel => item !== 'open')
  const missed = (delivery.missed ?? []).map((item) => `${notSent(item)}.`).join(' ')
  // A text goes to the phone's number, not to a browser: only a notification names where it shows.
  const lead = sent.length === 2 ? `${delivery.label}에 문자와 알림을 보냈어요.`
    : sent[0] === 'sms' ? `${delivery.label}에 문자를 보냈어요.`
      : sent[0] === 'push' ? `${where}에 알림을 보냈어요.`
        : delivery.standalone ? `${delivery.label.includes('홈 화면') ? delivery.label : `${delivery.label}의 홈 화면`}에서 WorkPass를 열면 보여요.`
          : `${where}에서 WorkPass를 열면 보여요.`
  return missed ? `${lead} ${missed}` : lead
}
