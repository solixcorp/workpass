import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch } from '@/lib/api'
import { slugify } from '@/lib/integrations'

export const PROVIDER_KINDS = ['google', 'microsoft', 'okta', 'oidc'] as const
export type ProviderKind = (typeof PROVIDER_KINDS)[number]

/** How each kind is set up. `issuer` is filled in only where it is the same for everyone. */
export const KIND_INFO: Record<ProviderKind, { label: string; name: string; issuer: string; example: string; hint: string }> = {
  google: {
    label: 'Google',
    name: 'Google',
    issuer: 'https://accounts.google.com',
    example: 'https://accounts.google.com',
    hint: 'Google은 항상 이 주소를 써요.',
  },
  microsoft: {
    label: 'Microsoft Entra ID',
    name: 'Microsoft',
    issuer: '',
    example: 'https://login.microsoftonline.com/<테넌트 ID>/v2.0',
    hint: '회사의 테넌트 ID가 들어간 주소를 넣으세요. common이나 organizations 주소는 쓸 수 없어요.',
  },
  okta: { label: 'Okta', name: 'Okta', issuer: '', example: 'https://company.okta.com', hint: 'Okta 관리 화면에 나오는 발급자(Issuer) 주소예요.' },
  oidc: { label: '다른 OIDC 서비스', name: '', issuer: '', example: 'https://id.example.com', hint: '디스커버리 문서의 issuer 값과 글자까지 같아야 해요.' },
}

export type IdentityProvider = {
  id: string
  slug: string
  name: string
  kind: ProviderKind
  issuer: string
  clientId: string
  hasClientSecret: boolean
  scopes: string[]
  emailDomains: string[]
  jitProvisioning: boolean
  autoLinkByEmail: boolean
  enabled: boolean
  callbackUrl: string
  createdAt: string
  updatedAt: string
}

export const identityProvidersQuery = queryOptions({
  queryKey: ['admin', 'identity-providers'],
  queryFn: async () => (await apiFetch<{ providers: IdentityProvider[] }>('/api/admin/identity-providers')).providers,
})

export type ProviderDraft = Pick<IdentityProvider, 'slug' | 'name' | 'kind' | 'issuer' | 'clientId' | 'emailDomains' | 'jitProvisioning' | 'autoLinkByEmail'> & {
  clientSecret: string
  /** Separated by spaces, as in an authorization request. */
  scopes: string
}

export function emptyProviderDraft(): ProviderDraft {
  const { name, issuer } = KIND_INFO.google
  return { slug: slugify(name), name, kind: 'google', issuer, clientId: '', clientSecret: '', scopes: 'openid profile email', emailDomains: [], jitProvisioning: false, autoLinkByEmail: true }
}

export function providerDraftFrom({ slug, name, kind, issuer, clientId, scopes, emailDomains, jitProvisioning, autoLinkByEmail }: IdentityProvider): ProviderDraft {
  return { slug, name, kind, issuer, clientId, clientSecret: '', scopes: scopes.join(' '), emailDomains, jitProvisioning, autoLinkByEmail }
}

/** Another kind: what the last one filled in goes with it, what the person typed stays. */
export function withKind(draft: ProviderDraft, kind: ProviderKind, isNew: boolean): ProviderDraft {
  const before = KIND_INFO[draft.kind]
  const after = KIND_INFO[kind]
  const issuer = !draft.issuer.trim() || draft.issuer === before.issuer || after.issuer ? after.issuer : draft.issuer
  if (!isNew) return { ...draft, kind, issuer }
  const name = !draft.name.trim() || draft.name === before.name ? after.name : draft.name
  return { ...draft, kind, issuer, name, slug: draft.slug === slugify(draft.name) ? slugify(name) : draft.slug }
}

const words = (text: string) => [...new Set(text.split(/\s+/).filter(Boolean))]
const domainsOf = (draft: ProviderDraft) => [...new Set(draft.emailDomains.map((domain) => domain.trim().toLowerCase().replace(/^@/, '')).filter(Boolean))]
const DOMAIN = /^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?!-)[a-z0-9-]{1,63}(?<!-)$/

function issuerUrl(text: string): URL | null {
  const value = text.trim()
  if (!/^https:\/\//i.test(value) || !URL.canParse(value)) return null
  const url = new URL(value)
  return url.username || url.password || url.search || url.hash ? null : url
}

export function providerDraftProblem(draft: ProviderDraft, existing: IdentityProvider | null): string | null {
  if (!draft.name.trim()) return '이름을 넣으세요.'
  if (!/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(draft.slug)) return '식별자는 영문 소문자, 숫자, 하이픈만 쓸 수 있고 글자나 숫자로 시작하고 끝나야 해요.'
  const issuer = issuerUrl(draft.issuer)
  if (!issuer) return '발급자 주소는 https://로 시작하고 물음표(?)나 #이 없는 주소여야 해요.'
  if (draft.kind === 'microsoft' && /^\/(?:common|organizations|consumers)(?:\/|$)/i.test(issuer.pathname)) return KIND_INFO.microsoft.hint
  if (!draft.clientId.trim()) return '클라이언트 ID를 넣으세요.'
  if (!draft.clientSecret.trim()) {
    if (!existing?.hasClientSecret) return '클라이언트 비밀키를 넣으세요.'
    if (new URL(existing.issuer).origin !== issuer.origin) return '발급자 주소의 서버가 바뀌면 클라이언트 비밀키를 다시 넣어야 해요.'
  }
  const wrong = domainsOf(draft).find((domain) => !DOMAIN.test(domain))
  if (wrong !== undefined) return `이메일 도메인 ‘${wrong}’이(가) 올바르지 않아요. company.com처럼 넣으세요.`
  return null
}

export function providerBody(draft: ProviderDraft, isNew: boolean) {
  const secret = draft.clientSecret.trim()
  return {
    ...(isNew ? { slug: draft.slug } : {}),
    name: draft.name.trim(),
    kind: draft.kind,
    issuer: draft.issuer.trim(),
    clientId: draft.clientId.trim(),
    // Left out to keep the stored one; the server refuses an empty value.
    ...(secret ? { clientSecret: secret } : {}),
    scopes: words(draft.scopes),
    emailDomains: domainsOf(draft),
    jitProvisioning: draft.jitProvisioning,
    autoLinkByEmail: draft.autoLinkByEmail,
  }
}

/** Accounts would be made for anybody the provider lets in, and for Google that is everybody. */
export const opensToAnyone = (draft: ProviderDraft) => draft.jitProvisioning && domainsOf(draft).length === 0

const ANSWERS: Record<string, string> = {
  'Invalid input': '입력한 값을 확인하세요. 발급자 주소, 범위, 이메일 도메인의 형식이 맞아야 해요.',
  'Provider already exists': '같은 식별자의 외부 로그인이 이미 있어요. 식별자를 바꾸세요.',
  'Sealing key is not configured': '서버에 AEAD_SEALING_KEY가 없어 비밀키를 저장할 수 없어요. 배포 설정에 키를 넣은 뒤 이용하세요.',
  'A new client secret is required when changing the issuer origin': '발급자 주소의 서버가 바뀌면 클라이언트 비밀키를 다시 넣어야 해요.',
  'Not found': '이미 삭제된 외부 로그인이에요. 화면을 새로 고치세요.',
}

/** The server answers these requests in English, except for the refused deletion. */
export function providerFailure(error: unknown, fallback: string): string {
  if (!(error instanceof ApiError)) return fallback
  if (error.status === 409 && /삭제/.test(error.message)) return '켜져 있는 외부 로그인은 삭제할 수 없어요. 먼저 끄세요.'
  return ANSWERS[error.message] ?? (/[가-힣]/.test(error.message) ? error.message : fallback)
}
