/** 메시지 발송 without its screens: what the page says about a channel, and what its form sends. */

export type Kind = 'email' | 'sms'
export type FieldSpec = {
  key: string
  label: string
  secret?: boolean
  required?: boolean
  placeholder?: string
  help?: string
  type?: 'text' | 'number' | 'select'
  options?: Array<{ value: string; label: string }>
}
export type ProviderSpec = { id: string; label: string; description: string; fields: FieldSpec[] }
export type KindView = {
  source: 'console' | 'deployment' | 'none'
  provider: string | null
  values: Record<string, string>
  secretsSet: Record<string, boolean>
  available: boolean
  updatedAt: string | null
}
export type DeliveryView = Record<Kind, KindView> & {
  /** What sends verification codes by text. `delivery` is the 문자 channel itself. */
  smsOtp: { provider: 'koreaaitel' | 'delivery' | null; available: boolean }
  catalog: Record<Kind, ProviderSpec[]> & { common: Record<Kind, FieldSpec[]> }
  canStoreSecrets: boolean
}

/** What each service is called in a sentence (with its 로/으로), and the one line that helps to choose it. */
const PROVIDERS: Record<string, { to: string; hint: string }> = {
  resend: { to: 'Resend로', hint: 'API 키 하나면 돼요.' },
  smtp: { to: 'SMTP 서버로', hint: '이미 쓰는 메일 서버나 Gmail, Microsoft 365 같은 서비스로 보내요.' },
  cloudflare: { to: 'Cloudflare로', hint: 'Cloudflare에서 인증한 도메인의 주소로 보내요.' },
  maileroo: { to: 'Maileroo로', hint: '발송 키 하나면 돼요.' },
  ses: { to: 'Amazon SES로', hint: 'AWS 계정의 SES로 보내요.' },
  koreaaitel: { to: '한국AI통신으로', hint: '알림과 인증 코드를 모두 보내요. 국내 번호로만 보낼 수 있어요.' },
  solapi: { to: '솔라피로', hint: '국내 서비스예요. 010 번호로만 보낼 수 있어요.' },
  twilio: { to: 'Twilio로', hint: '해외 번호로도 보낼 수 있어요.' },
  webhook: { to: '웹훅으로', hint: '직접 만든 발송 서버로 요청을 보내요.' },
}

export const providerHint = (spec: ProviderSpec) => PROVIDERS[spec.id]?.hint ?? spec.description
const providerTo = (id: string) => PROVIDERS[id]?.to ?? `${id}(으)로`

export const CHANNELS: Record<Kind, { title: string; what: string; form: string; missing: string; stop: string }> = {
  email: {
    title: '이메일',
    what: '메일',
    form: '이메일을 보낼 서비스',
    missing: '비밀번호 설정 링크를 직접 전해야 하고, 메일로 코드를 받을 수 없어요.',
    stop: '서버 설정이 없으면 그때부터 메일을 보낼 수 없어요.',
  },
  sms: {
    title: '문자',
    what: '문자',
    form: '문자를 보낼 서비스',
    missing: '문자로 코드를 받을 수 없어요.',
    stop: '서버 설정이 없으면 그때부터 문자를 보낼 수 없어요.',
  },
}

/** Where a channel sends now and whether it can, in one line. */
export function channelState(kind: Kind, view: KindView): { text: string; trouble: 'unset' | 'broken' | null } {
  if (view.source === 'none' || !view.provider) {
    // The development mailbox has no provider, yet it takes messages.
    return view.available ? { text: '개발용 메일함으로 보내요.', trouble: null } : { text: CHANNELS[kind].missing, trouble: 'unset' }
  }
  const to = providerTo(view.provider)
  if (!view.available && view.provider === 'cloudflare') return { text: '보내는 주소가 없거나 서버에 Cloudflare 메일이 연결되지 않아서 보낼 수 없어요.', trouble: 'broken' }
  if (!view.available) return { text: `${to} 보내려고 하지만 빠진 값이 있어요. 서비스와 키를 확인해 주세요.`, trouble: 'broken' }
  const { from, url } = view.values
  const target = view.provider === 'webhook' ? hostOf(url) : from
  return { text: target ? `${view.provider === 'webhook' ? `${target} ${to}` : `${target}에서 ${to}`} 보내요.` : `${to} 보내요.`, trouble: null }
}

/** The line about codes by text when another service than the 문자 channel sends them; null when that channel does. */
export function codeState(smsOtp: DeliveryView['smsOtp'], sms?: Pick<KindView, 'provider' | 'available'>): { text: string; trouble: 'broken' | null } | null {
  if (smsOtp.provider === 'delivery' || (smsOtp.available && sms?.available && sms.provider === smsOtp.provider)) return null
  if (smsOtp.available) return { text: '한국AI통신으로 보내요.', trouble: null }
  return { text: smsOtp.provider ? '서버에 한국AI통신 키가 없어서 문자로 코드를 받을 수 없어요.' : '서버에 정한 서비스를 알 수 없어서 문자로 코드를 받을 수 없어요.', trouble: 'broken' }
}

const FIELDS: Record<string, Partial<FieldSpec>> = {
  from: { help: '서비스에서 도메인 인증을 마친 주소여야 해요.' },
  fromName: { placeholder: '비워 두면 WorkPass' },
  replyTo: { label: '답장받을 주소' },
  'smtp.port': { required: true },
  'smtp.password': { help: '로그인 없이 보내는 서버면 사용자 이름과 비밀번호를 비워 두세요.' },
  'ses.endpoint': { label: '다른 엔드포인트', placeholder: 'https://email.ap-northeast-2.amazonaws.com' },
  'koreaaitel.from': { label: '발신번호', help: '한국AI통신에 문자 발신번호로 등록해 승인된 번호만 쓸 수 있어요.' },
  'solapi.from': { label: '발신번호', help: '솔라피에 등록한 번호만 쓸 수 있어요.' },
  'twilio.from': { help: undefined },
  'webhook.url': { help: '받는 번호, 코드, 내용, 시각을 JSON으로 보내요: { to, code, text, sentAt }' },
  'webhook.token': { label: '인증 토큰', help: '넣으면 Authorization: Bearer 헤더로 함께 보내요.' },
}
const SECURITY = [
  { value: 'starttls', label: 'STARTTLS', port: '587' },
  { value: 'implicit_tls', label: 'TLS', port: '465' },
  { value: 'off', label: '암호화 안 함', port: '25' },
]

/** Fields few people need; folded away unless one of them has a value. */
export const isRare = (key: string) => key === 'replyTo' || key === 'endpoint'

/** The fields of a provider in the order they are filled in, with this page's words. */
export function fieldsOf(kind: Kind, provider: string, catalog: DeliveryView['catalog']): FieldSpec[] {
  const own = catalog[kind].find((spec) => spec.id === provider)?.fields ?? []
  return [...own, ...catalog.common[kind]].map((field) => ({
    ...field,
    ...FIELDS[field.key],
    ...FIELDS[`${provider}.${field.key}`],
    ...(provider === 'smtp' && field.key === 'security' ? { options: SECURITY.map(({ value, label, port }) => ({ value, label: `${label} (${port})` })) } : {}),
  }))
}

/** The port an older configuration without one is sent to: the server only takes 587 for STARTTLS. New ones always store theirs. */
const storedPort = (values: Record<string, string>) => values.port || ((values.security || 'starttls') === 'starttls' ? '587' : '465')

/** The plain values a form starts with. The port is always said. */
export function startValues(provider: string, view: KindView): Record<string, string> {
  // The server says its own sender only for Cloudflare, which needs nothing else.
  const stored = view.provider === provider && (view.source === 'console' || provider === 'cloudflare') ? { ...view.values } : null
  if (provider !== 'smtp') return stored ?? {}
  return stored ? { ...stored, security: stored.security || 'starttls', port: storedPort(stored) } : { security: 'starttls', port: '587' }
}

/** Another encryption takes its usual port along, unless the port was somebody's own choice. */
export function withSecurity(values: Record<string, string>, next: string): Record<string, string> {
  const port = (value: string | undefined) => SECURITY.find((option) => option.value === (value || 'starttls'))?.port
  return { ...values, security: next, port: !values.port || values.port === port(values.security) ? (port(next) ?? '') : values.port }
}

function hostOf(url: string | undefined): string | null {
  try {
    return url ? new URL(url).host : null
  } catch {
    return null
  }
}

/** Where a secret is sent, as the server compares it. Another place, or a less covered way there, must not get what was stored for this one. */
function target(provider: string, values: Record<string, string>): string {
  const address = (url: string | undefined) => {
    try {
      return new URL((url ?? '').trim()).href.replace(/\/+$/, '')
    } catch {
      return url ?? ''
    }
  }
  if (provider === 'smtp') return [(values.host ?? '').trim().toLowerCase(), storedPort(values), values.security || 'starttls'].join(' ')
  if (provider === 'webhook') return address(values.url)
  if (provider === 'ses') return address(values.endpoint?.trim() || `https://email.${(values.region ?? '').trim()}.amazonaws.com`)
  return ''
}

export type Draft = {
  values: Record<string, string>
  /** What was typed for a secret. Null takes the stored one away. */
  secrets: Record<string, string | null | undefined>
}
type Problem = { field: string; text: string }
export type Prepared = { problem: Problem; body: null } | { problem: null; body: { provider: string; values: Record<string, string>; secrets: Record<string, string | null> } }

const MAILBOX = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/

/** What is sent for a filled-in form, or the first thing to put right. A stored secret that was left alone is not in it. */
export function prepareDelivery(provider: string, fields: readonly FieldSpec[], draft: Draft, view: KindView): Prepared {
  const stored = view.source === 'console' && view.provider === provider ? view : null
  const moved = stored !== null && target(provider, draft.values) !== target(provider, stored.values)
  const values: Record<string, string> = {}
  const secrets: Record<string, string | null> = {}
  const stop = (field: string, text: string): Prepared => ({ problem: { field, text }, body: null })

  for (const field of fields) {
    const ask = `${field.label} 칸을 채워 주세요.`
    if (field.secret) {
      const kept = stored?.secretsSet[field.key] ?? false
      const typed = draft.secrets[field.key]
      if (typeof typed === 'string' && typed.trim()) secrets[field.key] = typed.trim()
      else if (kept && typed === null) secrets[field.key] = null
      else if (kept && moved) return stop(field.key, '보낼 곳이나 암호화 방식을 바꾸면 이 값을 다시 입력해야 해요. 저장된 값은 새로 정한 곳으로 보내지 않아요.')
      else if (!kept && field.required) return stop(field.key, ask)
      continue
    }
    const value = (draft.values[field.key] ?? '').trim()
    if (!value && field.required) return stop(field.key, ask)
    if ((field.key === 'replyTo' || (field.key === 'from' && fields.some(({ key }) => key === 'replyTo'))) && value && !MAILBOX.test(value)) {
      return stop(field.key, 'no-reply@example.com처럼 메일 주소로 입력해 주세요.')
    }
    if ((field.key === 'url' || field.key === 'endpoint') && value && !/^https:\/\/[^\s]+$/.test(value)) return stop(field.key, 'https://로 시작하는 주소를 입력해 주세요.')
    if (field.key === 'port' && value && !['25', '465', '587', '2525'].includes(value)) return stop(field.key, '25, 465, 587, 2525 중 하나를 입력해 주세요.')
    if (value) values[field.key] = value
  }
  return { problem: null, body: { provider, values, secrets } }
}

/** Who the test goes to, as the server takes it, or null when it is no address or number it can send to. */
export function testTarget(kind: Kind, typed: string): string | null {
  if (kind === 'email') return MAILBOX.test(typed.trim()) ? typed.trim() : null
  const digits = typed.replace(/[\s-]/g, '')
  return /^010\d{8}$/.test(digits) ? digits : null
}
