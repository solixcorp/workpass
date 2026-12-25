/**
 * How the IP information reads in Korean. Every value from the outside service is
 * a word of its own enumeration or plain text; a word not listed here is left out
 * rather than shown in English. The scores and verdicts are the
 * service's own; none of ours is added up.
 */

import type { AddressFlags, AddressSnapshot, ListState, Lookup, NetworkType } from './types'

/** 받침 ending: 이에요 after one, 예요 after a vowel. Non-Hangul endings count as vowels except digits read with one. */
export function isYeyo(word: string): string {
  const last = word.trim().slice(-1)
  const code = last.charCodeAt(0)
  if (code >= 0xac00 && code <= 0xd7a3) return (code - 0xac00) % 28 === 0 ? '예요' : '이에요'
  if (/[013678]/.test(last)) return '이에요'
  if (/[lmnLMN]/.test(last)) return '이에요'
  return '예요'
}

export const withYeyo = (word: string) => `${word}${isYeyo(word)}`

export function countryName(code: string | null | undefined): string | null {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return null
  const upper = code.toUpperCase()
  try {
    const name = new Intl.DisplayNames(['ko'], { type: 'region' }).of(upper)
    return name && name !== upper ? name : null
  } catch {
    return null
  }
}

export const TYPE_LABEL: Record<NetworkType, string> = {
  residential: '가정용 인터넷',
  mobile: '휴대폰 인터넷',
  datacenter: '데이터센터',
  business: '회사 회선',
  education: '학교·연구기관 회선',
  government: '정부기관 회선',
  isp: '통신사 회선',
  public_service: '공용 서비스',
}

export const TYPE_SHORT: Record<NetworkType, string> = {
  residential: '가정용',
  mobile: '휴대폰',
  datacenter: '데이터센터',
  business: '회사 회선',
  education: '학교망',
  government: '정부망',
  isp: '통신사',
  public_service: '공용 서비스',
}

export const typeLabel = (type: string | null | undefined) => (type && type in TYPE_LABEL ? TYPE_LABEL[type as NetworkType] : null)
export const typeShort = (type: string | null | undefined) => (type && type in TYPE_SHORT ? TYPE_SHORT[type as NetworkType] : null)

/** The source's own suspicions, each as it would be said in a sign-in row. */
export function notableFlags(flags: Partial<AddressFlags> | null | undefined): string[] {
  if (!flags) return []
  return [
    flags.tor ? 'Tor' : null,
    flags.vpn ? 'VPN 의심' : null,
    flags.proxy ? '프록시 의심' : null,
    flags.abuser ? '악용 신고 있음' : null,
  ].filter((item): item is string => item !== null)
}

/** `가정용 · KT`, `VPN 의심 · 데이터센터 · Amazon`: what a sign-in row says of its address. */
export function shortSummary(snapshot: AddressSnapshot | null | undefined): string | null {
  if (!snapshot) return null
  const parts = [...notableFlags(snapshot.flags), typeShort(snapshot.type), snapshot.provider].filter(Boolean)
  return parts.length ? [...new Set(parts)].join(' · ') : null
}

/** "대한민국 KT 가정용 인터넷이에요. VPN이나 프록시 흔적이 없어요." */
export function firstAnswer(snapshot: AddressSnapshot | null | undefined, blocklisted = 0): string | null {
  if (!snapshot) return null
  const type = typeLabel(snapshot.type)
  const where = [countryName(snapshot.countryCode), snapshot.provider].filter(Boolean).join(' ')
  const first = type ? `${where ? `${where} ` : ''}${withYeyo(type)}.` : where ? `${where}의 주소예요.` : null
  const flags = snapshot.flags
  const found = [flags.tor ? 'Tor' : null, flags.vpn ? 'VPN' : null, flags.proxy ? '프록시' : null].filter(Boolean) as string[]
  let second: string
  if (found.length) second = `${found.join(', ')}${found[found.length - 1] === 'VPN' ? '으로' : '로'} 보여요.`
  else if (flags.vpn === false && flags.proxy === false && flags.tor !== true) second = 'VPN이나 프록시 흔적이 없어요.'
  else second = 'VPN이나 프록시인지는 확인하지 못했어요.'
  const lists = blocklisted > 0 ? ` 차단 목록 ${blocklisted}곳에 올라 있어요.` : ''
  return [first, second].filter(Boolean).join(' ') + lists
}

/** 예 / 아니요 / 확인 못 함. */
export const tri = (value: boolean | null | undefined) => (value === true ? '예' : value === false ? '아니요' : '확인 못 함')

/** "3분 전", "5시간 전", "2일 전". */
export function ageText(at: string | null | undefined, now = Date.now()): string | null {
  if (!at) return null
  const then = Date.parse(at)
  if (!Number.isFinite(then)) return null
  const minutes = Math.max(0, Math.floor((now - then) / 60_000))
  if (minutes < 1) return '방금'
  if (minutes < 60) return `${minutes}분 전`
  const hours = Math.floor(minutes / 60)
  if (hours < 48) return `${hours}시간 전`
  return `${Math.floor(hours / 24)}일 전`
}

/** Why the service did not answer the last time. */
export const FAILURE_TEXT: Record<string, string> = {
  timeout: '제때 답하지 않았어요',
  network: '연결하지 못했어요',
  rate_limited: '요청이 많다며 거절했어요',
  server_error: '서비스에 문제가 있었어요',
  refused: '조회를 거절했어요',
  redirect: '다른 곳으로 보내려 해서 따라가지 않았어요',
  too_large: '답이 너무 커서 읽지 않았어요',
  invalid: '알아볼 수 없는 답이 왔어요',
  pending: '아직 정리하는 중이라고 했어요',
  budget: '정해 둔 조회 횟수를 다 써서 묻지 않았어요',
}

/** The service's own score, by the bands it uses itself. */
export function trustBand(score: number | null | undefined): string | null {
  if (typeof score !== 'number') return null
  if (score >= 95) return '매우 깨끗함'
  if (score >= 80) return '깨끗함'
  if (score >= 50) return '양호'
  if (score >= 25) return '보통'
  return '의심'
}

/** The colour of a state: good, to look at, bad, or no judgement. */
export type Tone = 'ok' | 'warn' | 'danger' | 'plain'
export const trustTone = (score: number): Tone => (score >= 50 ? 'ok' : score >= 25 ? 'warn' : 'danger')

const ABUSER_LEVEL: Record<string, string> = {
  safe: '안전', very_low: '매우 낮음', low: '낮음', elevated: '다소 높음', medium: '보통', high: '높음', very_high: '매우 높음', veryhigh: '매우 높음',
}
export const abuserLevel = (level: string | null | undefined) => (level ? ABUSER_LEVEL[level] ?? null : null)

const RPKI: Record<string, string> = {
  valid: '등록과 일치',
  invalid: '등록과 어긋남',
  notfound: '등록 없음',
}
export const rpkiText = (value: string | null | undefined) => (value ? RPKI[value] ?? null : null)

const COMPANY_TYPE: Record<string, string> = {
  isp: '통신사', hosting: '호스팅', datacenter: '데이터센터', business: '회사', education: '교육기관', government: '정부기관', anycast_dns: '공용 DNS',
}
export const companyType = (value: string | null | undefined) => (value ? COMPANY_TYPE[value] ?? null : null)

/** The service's AI verdict, when its words are known. */
const VERDICT: Record<string, string> = {
  'clean residential': '깨끗한 가정용',
  'clean mobile': '깨끗한 휴대폰 인터넷',
  'clean business': '깨끗한 회사 회선',
  'residential': '가정용',
  'datacenter': '데이터센터',
  'hosting': '호스팅',
  'vpn': 'VPN',
  'proxy': '프록시',
  'tor exit': 'Tor 출구',
  'suspicious': '의심스러움',
  '公共 dns 任播': '공용 DNS',
}
export const verdictText = (label: string | null | undefined) => (label ? VERDICT[label.trim().toLowerCase()] ?? null : null)

export function verdictTone(label: string | null | undefined): Tone {
  const word = label?.trim().toLowerCase() ?? ''
  if (word.startsWith('clean') || word === 'residential') return 'ok'
  if (word === 'datacenter' || word === 'hosting') return 'warn'
  return ['vpn', 'proxy', 'tor exit', 'suspicious'].includes(word) ? 'danger' : 'plain'
}

/** The trend word of the /24's activity, as the service's page explains it. Unknown words are left out. */
export const HEAT_MODE: Record<string, { label: string; about: string }> = {
  热门: { label: '관심 많음', about: '관심이 아주 많은 대역이에요. 프록시, NAT, WARP처럼 여럿이 함께 쓰는 출구일 수도 있어요.' },
  活跃: { label: '활발함', about: '관심이 많은 대역이에요. 새로 쓰이기 시작한 대역일 수도 있어요.' },
  正常: { label: '보통', about: '보통 수준이에요. 흔한 주소이거나 자기 주소를 확인한 사람이 있었던 정도예요.' },
  冷门: { label: '조용함', about: '거의 쓰이지 않고 눈에 띄지 않는 대역이에요.' },
}

export const PING_PLACES: Record<string, string> = {
  n01: '중국 상하이', n02: '홍콩', n03: '일본 도쿄', n04: '싱가포르', n09: '미국 로스앤젤레스', n11: '캐나다 밴쿠버', n13: '독일 프랑크푸르트', n15: '프랑스 파리',
}

export const CATEGORY: Record<string, string> = { Spam: '스팸', Botnet: '봇넷', Malware: '악성코드', Reputation: '평판', 'Proxy/Tor': '프록시·Tor' }

/** What each blocklist collects, by its zone. */
export const LIST_ABOUT: Record<string, string> = {
  'zen.spamhaus.org': '스팸 발송지, 감염된 기기, 그리고 메일을 직접 보내지 않아야 하는 가정용 주소(PBL)를 함께 모은 목록',
  'bl.spamcop.net': '스팸 신고가 들어온 주소',
  'b.barracudacentral.org': '메일 평판이 나쁜 주소',
  'dnsbl.dronebl.org': '봇넷, 열린 프록시, 무차별 대입에 쓰인 주소',
  'psbl.surriel.com': '스팸 함정 메일함에 메일을 보낸 주소',
  'bl.blocklist.de': '서버에 로그인 시도나 공격을 한 주소',
  'db.wpbl.info': '스팸을 보낸 주소',
  'truncate.gbudb.net': '거의 스팸만 보내는 주소',
  'opm.tornevall.org': '프록시와 Tor 출구로 쓰인 주소',
  'hostkarma.junkemailfilter.com': '메일 평판 (좋음, 섞임, 나쁨)',
  'all.s5h.net': '스팸과 악용 주소',
  'ix.manitu.net': '스팸을 보낸 주소',
}

const DRONEBL: Record<number, string> = {
  1: '시험용 항목', 2: '분석용 표본', 3: 'IRC 스팸 봇', 5: '스팸 발송 봇', 6: '알 수 없는 웜이나 스팸 봇', 7: '디도스 공격 봇',
  8: '열린 SOCKS 프록시', 9: '열린 HTTP 프록시', 10: '프록시 연결 고리', 11: '웹 프록시', 12: '열린 DNS 서버', 13: '무차별 대입 공격',
  14: '열린 WinGate 프록시', 15: '감염된 공유기', 16: '스스로 퍼지는 웜', 17: '자동으로 찾은 봇넷', 18: 'IRC에서 본 메일 서버형 이름', 19: '악용된 VPN 서비스',
  255: '분류되지 않은 위협',
}

/** What one returned code says. */
export function reasonText(key: string, code: string): string {
  const fixed: Record<string, string> = {
    spamhaus_sbl: '스팸 발송지로 올라 있어요 (SBL)',
    spamhaus_css: '스팸을 나눠 보내는 곳으로 올라 있어요 (CSS)',
    spamhaus_xbl: '감염되었거나 악용된 기기로 올라 있어요 (XBL)',
    spamhaus_drop: '범죄에 쓰이는 대역으로 올라 있어요 (DROP)',
    spamhaus_bcl: '봇넷 조종 서버로 올라 있어요 (BCL)',
    spamhaus_pbl: '가정용·유동 주소 목록(PBL)이에요. 메일을 직접 보내지 말라는 정책 목록이라 가정용 인터넷이면 보통 올라 있어요. 위험 신호가 아니에요.',
    spamhaus_pbl_isp: '통신사가 올린 가정용·유동 주소 목록(PBL)이에요. 위험 신호가 아니에요.',
    spamhaus_typo: '목록 이름이 잘못된 조회라 답을 받지 못했어요',
    spamhaus_public_resolver: '공용 DNS로 물어서 Spamhaus가 답하지 않았어요',
    spamhaus_too_many: '조회가 너무 많아 Spamhaus가 답하지 않았어요',
    query_error: '목록이 오류로 답했어요',
    not_an_answer: '목록의 답으로 볼 수 없는 값이 왔어요',
    hostkarma_white: '믿을 만한 메일 발송지 목록에 있어요',
    hostkarma_nobl: '스팸만 보내는 곳은 아니라고 표시돼 있어요',
    hostkarma_yellow: '스팸과 정상 메일이 섞여 나오는 곳이에요',
    hostkarma_brown: '스팸만 보냈지만 아직 차단할 정도는 아니에요',
    hostkarma_black: '스팸 발송지로 올라 있어요',
    hostkarma_info: '목록에 오른 것이 아닌 참고 정보예요',
    listed: '목록에 올라 있어요',
  }
  if (fixed[key]) return fixed[key]
  const drone = /^dronebl_(\d+)$/.exec(key)
  if (drone && DRONEBL[Number(drone[1])]) return `${DRONEBL[Number(drone[1])]}로 올라 있어요`
  return `목록에 올라 있어요 (코드 ${code})`
}

export const LIST_STATE: Record<ListState, string> = {
  clear: '없음',
  listed: '올라 있음',
  policy: '정책 목록 (정상)',
  good: '좋은 평판',
  mixed: '섞여 있음',
  unchecked: '확인 못 함',
}

/** One sentence for the twelve lists together; a list that did not answer is never counted as clean. */
export function listsSentence(counts: Record<ListState, number>): string {
  const total = Object.values(counts).reduce((a, b) => a + b, 0)
  const answered = total - counts.unchecked
  const parts: string[] = []
  if (counts.listed) parts.push(`${total}곳 중 ${counts.listed}곳에 올라 있어요.`)
  else if (answered) parts.push(`확인한 ${answered}곳 중 위험 목록에 올린 곳은 없어요.`)
  if (counts.policy) parts.push('가정용 주소 정책 목록(PBL)에 있는데, 가정용 인터넷이면 보통 그래요.')
  if (counts.unchecked) parts.push(`${counts.unchecked}곳은 답이 없어 확인하지 못했어요.`)
  return parts.join(' ')
}

/** Whether the address looks like one the console may ask about: a hint only, the server decides. */
export function looksPublic(ip: string): boolean {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    if ([a, b, Number(v4[3]), Number(v4[4])].some((part) => part > 255)) return false
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false
    if (a === 100 && b >= 64 && b <= 127) return false
    if (a === 169 && b === 254) return false
    if (a === 172 && b >= 16 && b <= 31) return false
    if (a === 192 && b === 168) return false
    if (a === 192 && b === 0 && (Number(v4[3]) === 0 || Number(v4[3]) === 2)) return false
    if (a === 198 && (b === 18 || b === 19)) return false
    if (a === 198 && b === 51 && Number(v4[3]) === 100) return false
    if (a === 203 && b === 0 && Number(v4[3]) === 113) return false
    return true
  }
  if (!/^[0-9a-f:.]+$/i.test(ip) || !ip.includes(':')) return false
  const lower = ip.toLowerCase()
  if (lower.startsWith('::ffff:')) return looksPublic(lower.slice(7))
  if (lower.startsWith('2001:db8') || lower.startsWith('3fff:')) return false
  return /^[23][0-9a-f]{0,3}:/.test(lower)
}

/** The snapshot shape of the full lookup, for the one-line answer. */
export function snapshotOfLookup(lookup: Lookup | null | undefined): AddressSnapshot | null {
  if (!lookup) return null
  const type = lookup.flags.publicService ? 'public_service'
    : lookup.flags.datacenter || lookup.companyType === 'hosting' || lookup.asnKind === 'hosting' || lookup.asnKind === 'cdn' ? 'datacenter'
      : lookup.flags.mobile || lookup.asnKind === 'mobile' ? 'mobile'
        : lookup.companyType === 'business' ? 'business'
          : lookup.companyType === 'education' ? 'education'
            : lookup.companyType === 'government' ? 'government'
              : lookup.flags.residential || lookup.asnKind === 'residential' ? 'residential'
                : lookup.companyType === 'isp' ? 'isp' : null
  return {
    type, provider: lookup.companyName ?? lookup.isp ?? lookup.asOrganization, asn: lookup.asn, asOrganization: lookup.asOrganization,
    countryCode: lookup.place.countryCode, region: lookup.place.region, city: lookup.place.city, flags: lookup.flags, trustScore: lookup.trustScore,
  }
}
