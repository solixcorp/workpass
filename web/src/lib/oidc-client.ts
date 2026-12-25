import type { ApprovalMethod, ClientType, Discovery, FieldProblem, GrantKey, OidcClient } from './integrations'

/** The settings of an OAuth client as a form holds them. The rules here are the server's (src/applications/oidc-clients.ts). */
export type OidcDraft = {
  grants: GrantKey[]
  redirectUris: string[]
  postLogoutRedirectUris: string[]
  scopes: string[]
  tokenEndpointAuthMethod?: 'client_secret_basic' | 'client_secret_post'
  resources: string[]
  requirePkce: boolean
  dpop: boolean
  backchannelLogoutUri: string
  backchannelLogoutSessionRequired: boolean
}

const clean = (values: string[]) => values.map((value) => value.trim()).filter(Boolean)
const USER_SCOPES = ['openid', 'profile', 'email', 'offline_access', 'phone', 'groups']

export function defaultOidcDraft(type: ClientType, approval?: ApprovalMethod): OidcDraft {
  return {
    grants: approval ? [approval] : type === 'service' ? ['client_credentials'] : ['authorization_code'],
    redirectUris: approval ? [] : [''],
    postLogoutRedirectUris: [],
    scopes: type === 'service' ? [''] : ['profile', 'email'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    resources: [],
    requirePkce: true,
    dpop: false,
    backchannelLogoutUri: '',
    backchannelLogoutSessionRequired: false,
  }
}

export function draftFromClient(client: OidcClient): OidcDraft {
  const user = client.applicationType !== 'service'
  const method = client.tokenEndpointAuthMethod
  return {
    grants: client.grants,
    redirectUris: client.redirectUris.length ? client.redirectUris : [''],
    postLogoutRedirectUris: client.postLogoutRedirectUris,
    // Preserve clients provisioned with a different method, such as private_key_jwt.
    tokenEndpointAuthMethod: method === 'client_secret_post' || method === 'client_secret_basic' ? method : undefined,
    resources: client.resources ?? [],
    scopes: user ? client.scopes.filter((scope) => scope !== 'openid' && scope !== 'offline_access') : client.scopes.length ? client.scopes : [''],
    requirePkce: client.requirePkce,
    dpop: client.dpop,
    backchannelLogoutUri: client.backchannelLogoutUri ?? '',
    backchannelLogoutSessionRequired: client.backchannelLogoutSessionRequired ?? false,
  }
}

/** The request body for the server, with blank rows dropped. */
export function oidcBody(type: ClientType, draft: OidcDraft) {
  const service = type === 'service'
  const backchannelLogoutUri = service ? null : draft.backchannelLogoutUri.trim() || null
  return {
    grants: draft.grants,
    redirectUris: draft.grants.includes('authorization_code') ? clean(draft.redirectUris) : [],
    postLogoutRedirectUris: service ? [] : clean(draft.postLogoutRedirectUris),
    // An empty list means "profile and email" to the server, so what is always given is named.
    scopes: service ? clean(draft.scopes) : ['openid', ...clean(draft.scopes)],
    tokenEndpointAuthMethod: service || type === 'web' ? draft.tokenEndpointAuthMethod : undefined,
    resources: clean(draft.resources),
    requirePkce: draft.requirePkce,
    dpop: draft.dpop,
    backchannelLogoutUri,
    backchannelLogoutSessionRequired: backchannelLogoutUri !== null && draft.backchannelLogoutSessionRequired,
  }
}

const SIGN_IN_GRANTS: GrantKey[] = ['authorization_code', 'device_code', 'ciba']

/**
 * The ways to get a token this kind of app may be given. Device codes and CIBA are there only when the server has them
 * switched on (its discovery document says so), CIBA only for an app that keeps a secret, and what an app already has
 * stays so that it can be taken away.
 */
export function grantOptions(type: ClientType, discovery: Discovery | undefined, current: GrantKey[]): { options: GrantKey[]; locked: GrantKey[] } {
  if (type === 'service') return { options: ['client_credentials'], locked: ['client_credentials'] }
  const offered: Record<string, boolean> = {
    authorization_code: true,
    refresh_token: true,
    device_code: Boolean(discovery?.device_authorization_endpoint),
    ciba: type === 'web' && Boolean(discovery?.backchannel_authentication_endpoint),
  }
  const options = (['authorization_code', 'refresh_token', 'device_code', 'ciba'] as const).filter((grant) => offered[grant] || current.includes(grant))
  const signIn = options.filter((grant) => SIGN_IN_GRANTS.includes(grant))
  return { options, locked: signIn.length === 1 ? signIn : [] }
}

/** The same draft for another kind of app: what was typed stays, what that kind cannot have goes. */
export function retypeOidcDraft(draft: OidcDraft, type: Exclude<ClientType, 'service'>): OidcDraft {
  const grants = draft.grants.filter((grant) => grant !== 'ciba' || type === 'web')
  return { ...draft, grants: grants.some((grant) => SIGN_IN_GRANTS.includes(grant)) ? grants : ['authorization_code', ...grants] }
}

/** What is wrong with an address the server would refuse, or null. */
export function clientUriProblem(value: string, type: ClientType): string | null {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return type === 'native' ? '올바른 주소가 아니에요. myapp://callback 이나 https:// 주소를 넣으세요.' : '올바른 주소가 아니에요. https://로 시작하는 전체 주소를 넣으세요.'
  }
  if (value.length > 2048) return '주소가 너무 길어요.'
  if (value.includes('*')) return '별표(*)는 쓸 수 없어요. 주소를 하나씩 넣으세요.'
  if (url.hash || url.username || url.password) return '주소에 #이나 계정 정보를 넣을 수 없어요.'
  if (url.protocol === 'https:') return null
  if (url.protocol === 'http:') return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) ? null : 'https:// 주소여야 해요. http://는 localhost만 돼요.'
  if (type !== 'native') return 'https:// 주소여야 해요.'
  return /^(javascript|data|file|vbscript):$/i.test(url.protocol) ? '쓸 수 없는 주소예요.' : null
}

/** Whether the server would send a sign-out notice there (src/oauth/backchannel-uri.ts). */
function publicHttps(value: string): boolean {
  try {
    const url = new URL(value)
    const host = url.hostname.toLowerCase().replace(/\.$/, '')
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash && !host.includes(':') && !/^\d+(?:\.\d+)*$/.test(host) &&
      host.includes('.') && !/(?:^|\.)(?:localhost|local|internal)$/.test(host)
  } catch {
    return false
  }
}

/** What has to be fixed before the server would take the draft, in the order the form shows it. */
export function oidcProblems(type: ClientType, draft: OidcDraft): FieldProblem[] {
  const problems: FieldProblem[] = []
  const list = (field: string, values: string[], kind: ClientType) => {
    const index = values.findIndex((value) => value.trim() && clientUriProblem(value.trim(), kind))
    if (index >= 0) problems.push({ field, index, message: clientUriProblem(values[index]!.trim(), kind)! })
  }
  if (type === 'service') {
    const scopes = clean(draft.scopes)
    const bad = draft.scopes.findIndex((scope) => scope.trim() && !/^[A-Za-z0-9._:-]{1,100}$/.test(scope.trim()))
    const user = draft.scopes.findIndex((scope) => USER_SCOPES.includes(scope.trim()))
    if (!scopes.length) problems.push({ field: 'scopes', index: 0, message: '이 앱이 받을 수 있는 범위를 하나 이상 넣으세요.' })
    else if (bad >= 0) problems.push({ field: 'scopes', index: bad, message: '범위에는 영문, 숫자, . _ : - 만 쓸 수 있어요.' })
    else if (user >= 0) problems.push({ field: 'scopes', index: user, message: `${draft.scopes[user]!.trim()}은(는) 사용자 정보용 범위라서 API 서비스에 쓸 수 없어요.` })
  } else {
    if (draft.grants.includes('authorization_code')) {
      if (!clean(draft.redirectUris).length) problems.push({ field: 'redirectUris', index: 0, message: '로그인 리다이렉트 주소를 하나 이상 넣으세요.' })
      else list('redirectUris', draft.redirectUris, type)
    }
    if (!draft.grants.some((grant) => SIGN_IN_GRANTS.includes(grant))) problems.push({ field: 'grants', message: '사용자가 로그인하는 방법을 하나 이상 고르세요.' })
  }
  list('resources', draft.resources, 'web')
  if (type !== 'service') {
    list('postLogoutRedirectUris', draft.postLogoutRedirectUris, type)
    const uri = draft.backchannelLogoutUri.trim()
    if (uri && !publicHttps(uri)) problems.push({ field: 'backchannelLogoutUri', message: '인터넷에서 열리는 https:// 주소여야 해요. IP 주소와 사내 주소는 쓸 수 없어요.' })
  }
  return problems
}

/** The server's refusal of a client, at the field it is about. */
export function oidcServerProblem(message: string): FieldProblem | null {
  if (message.startsWith('승인되지 않은 로그아웃 주소')) return { field: 'backchannelLogoutUri', message: '아직 승인하지 않은 주소예요. 먼저 승인한 뒤 다시 저장하세요.' }
  if (message.startsWith('로그아웃 주소는')) return { field: 'backchannelLogoutUri', message: '인터넷에서 열리는 https:// 주소여야 해요.' }
  if (message.startsWith('등록되어 있고 사용 중인 리소스')) return { field: 'resources', message: '이 서버에 등록된 리소스 주소가 아니에요. 등록된 주소만 넣을 수 있어요.' }
  const label = Object.entries({ '리소스 주소': 'resources', '로그인 리다이렉트 주소': 'redirectUris', '로그아웃 리다이렉트 주소': 'postLogoutRedirectUris', 범위: 'scopes' }).find(([start]) => message.startsWith(start))
  return label ? { field: label[1], message } : null
}
