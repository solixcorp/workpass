import { ApiError, apiFetch, NetworkError } from './api'
import { detailProblems, launchUrlProblem, nameProblem, replyUrlProblem, slugProblem } from './application-form'
import { uploadApplicationIcon } from './application-icon'
import {
  canHoldRules,
  gateSubject,
  isApprovalMethod,
  normalizeSamlDraft,
  protocolForMethod,
  samlDraftFromProvider,
  samlProblems,
  samlServerProblem,
  type ClientType,
  type FieldProblem,
  type Method,
  type SamlDraft,
} from './integrations'
import { defaultOidcDraft, oidcBody, oidcProblems, oidcServerProblem, type OidcDraft } from './oidc-client'
import { swaSignInPage, SwaVaultError } from './swa-vault'

export type AssignChoice = 'everyone' | 'groups' | 'later'

/** Everything the form for a new app holds. A method reads only its own part. */
export type NewApplication = {
  name: string
  slug: string
  description: string
  categoryGroup: string
  hideFromDashboard: boolean
  launchUrl: string
  oidc: OidcDraft
  saml: SamlDraft
  wsfed: { realm: string; replyUrl: string }
  /** The page people sign in on. Its origin is what the server binds, the whole address is what the portal opens. */
  swaAddress: string
  choice: AssignChoice
  groups: string[]
  icon: File | null
}

/** Shown where groups cannot be set because of how the other side named itself. */
export const NO_GROUPS = '이 앱의 식별 값에 특수 문자(?, =, & 등)가 있어서 그룹을 지정할 수 없어요. 모든 사용자에게 허용하거나 앱을 끈 상태로 두세요.'

export function clientTypeOf(method: Method, type?: Exclude<ClientType, 'service'>): ClientType {
  if (method === 'api') return 'service'
  if (method === 'ciba') return 'web'
  if (method === 'device_code') return type === 'web' ? 'web' : 'native'
  return type ?? 'web'
}

export function emptyApplication(type: ClientType, method?: Method): NewApplication {
  return {
    name: '',
    slug: '',
    description: '',
    categoryGroup: '',
    hideFromDashboard: false,
    launchUrl: '',
    oidc: defaultOidcDraft(type, isApprovalMethod(method) ? method : undefined),
    saml: samlDraftFromProvider(),
    wsfed: { realm: '', replyUrl: '' },
    swaAddress: '',
    choice: 'everyone',
    groups: [],
    icon: null,
  }
}

/** What has to be fixed, in the order the form shows it. */
export function applicationProblems(method: Method, type: ClientType, draft: NewApplication): FieldProblem[] {
  const problems: FieldProblem[] = []
  const add = (field: string, message: string | null) => {
    if (message) problems.push({ field, message })
  }
  if (method === 'bookmark') add('launchUrl', draft.launchUrl.trim() ? launchUrlProblem(draft.launchUrl) : '포털에서 열 주소를 넣으세요.')
  add('name', nameProblem(draft.name))
  add('slug', slugProblem(draft.slug))
  if (method === 'oidc' || method === 'saml' || method === 'wsfed') add('launchUrl', launchUrlProblem(draft.launchUrl))
  problems.push(...detailProblems(draft))
  if (protocolForMethod(method) === 'oidc') problems.push(...oidcProblems(type, draft.oidc))
  if (method === 'saml') problems.push(...samlProblems(draft.saml))
  if (method === 'wsfed') {
    const realm = draft.wsfed.realm.trim()
    add('realm', !realm ? '앱이 정한 Realm 값을 넣으세요.' : realm.length > 2000 ? 'Realm이 너무 길어요.' : null)
    add('replyUrl', replyUrlProblem(draft.wsfed.replyUrl))
  }
  if (method === 'swa') {
    try {
      swaSignInPage(draft.swaAddress)
    } catch (error) {
      if (!(error instanceof SwaVaultError)) throw error
      add('swaAddress', error.message)
    }
  }
  if (method !== 'api' && draft.choice === 'groups') {
    const binding = method === 'saml' ? draft.saml.entityId.trim() : method === 'wsfed' ? draft.wsfed.realm.trim() : null
    if (!draft.groups.length) add('groups', '허용할 그룹을 하나 이상 고르세요.')
    else if (!canHoldRules(gateSubject(method, binding))) add('groups', NO_GROUPS)
  }
  return problems
}

/** The registration an app signs in through, which has to exist before the app. A bookmark has none. */
function providerRequest(method: Method, type: ClientType, draft: NewApplication): { path: string; body: Record<string, unknown> } | null {
  if (protocolForMethod(method) === 'oidc') {
    return { path: '/api/admin/oidc-clients', body: { name: draft.name.trim(), applicationType: type, ...oidcBody(type, draft.oidc) } }
  }
  if (method === 'saml') {
    return { path: '/api/admin/saml-service-providers', body: { entityId: draft.saml.entityId.trim(), ...normalizeSamlDraft(draft.saml), verifyCertificate: true } }
  }
  if (method === 'wsfed') {
    return { path: '/api/admin/wsfed-relying-parties', body: { realm: draft.wsfed.realm.trim(), replyUrl: draft.wsfed.replyUrl.trim() } }
  }
  // The registry keeps a plain identifier here; the display name lives on the app.
  if (method === 'swa') return { path: '/api/admin/swa-applications', body: { name: draft.slug, origin: swaSignInPage(draft.swaAddress).origin } }
  return null
}

function applicationBody(method: Method, draft: NewApplication, binding: string | null): Record<string, unknown> {
  const launchUrl = method === 'swa' ? swaSignInPage(draft.swaAddress).address : method === 'api' ? '' : draft.launchUrl.trim()
  return {
    slug: draft.slug,
    name: draft.name.trim(),
    description: draft.description.trim(),
    protocol: protocolForMethod(method),
    ...(binding ? { binding } : {}),
    ...(launchUrl ? { launchUrl } : {}),
    ...(draft.categoryGroup.trim() ? { categoryGroup: draft.categoryGroup.trim() } : {}),
    // Nobody signs in to an API service, so it has no place in the portal.
    hideFromDashboard: method === 'api' || draft.hideFromDashboard,
  }
}

export type CreatedApplication = {
  slug: string
  name: string
  method: Method
  clientType: ClientType
  clientId: string | null
  /** Shown once, never stored in the browser. */
  clientSecret: string | null
  enabled: boolean
  /** Whether it already has an address to be told about sign-outs at. */
  logoutSet: boolean
  iconFailed: boolean
}

/** The app was not made. `problem` says what to change, at a field when the server's answer is about one. */
export class CreateFailure extends Error {
  readonly field: string | null
  constructor(message: string, field: string | null = null) {
    super(message)
    this.name = 'CreateFailure'
    this.field = field
  }
}

type Call = <T>(path: string, init?: RequestInit) => Promise<T>
type Registered = { binding: string; remove: string; clientId: string | null; clientSecret: string | null }

function registered(method: Method, path: string, answer: Record<string, unknown>): Registered {
  if (protocolForMethod(method) === 'oidc') {
    const { client, clientSecret } = answer as { client: { clientId: string }; clientSecret: string | null }
    return { binding: client.clientId, remove: `${path}/${client.clientId}`, clientId: client.clientId, clientSecret }
  }
  const entry = (answer.provider ?? answer.party ?? answer.application) as { id: string; entityId?: string; realm?: string; origin?: string }
  return { binding: (entry.entityId ?? entry.realm ?? entry.origin)!, remove: `${path}/${entry.id}`, clientId: null, clientSecret: null }
}

/** A refusal in words, at the field it is about when that can be told. */
function createFailure(error: unknown, step: 'provider' | 'application' | 'finish', method: Method): CreateFailure {
  if (error instanceof NetworkError) return new CreateFailure('서버에 연결하지 못했어요. 입력한 내용은 그대로 있으니 잠시 뒤 다시 시도하세요.')
  if (!(error instanceof ApiError)) return new CreateFailure('앱을 만들지 못했어요. 입력한 내용은 그대로 있어요.')
  if (error.status === 409 && step === 'application') return new CreateFailure('같은 식별자의 앱이 이미 있어요. 다른 값을 넣으세요.', 'slug')
  if (step === 'application' && error.message.startsWith('launchUrl')) return new CreateFailure('포털에서 열 주소를 확인하세요.', method === 'swa' ? 'swaAddress' : 'launchUrl')
  if (step === 'provider' && error.status === 409) {
    if (error.message === 'Service provider already exists') return new CreateFailure('이 엔티티 ID를 쓰는 앱이 이미 있어요.', 'entityId')
    if (method === 'wsfed') return new CreateFailure('이 Realm을 쓰는 앱이 이미 있어요.', 'realm')
    if (method === 'swa') return new CreateFailure('이 사이트를 쓰는 앱이 이미 있어요. 사이트마다 앱을 하나만 만들 수 있어요.', 'swaAddress')
  }
  const problem = oidcServerProblem(error.message) ?? samlServerProblem(error.message)
  if (problem) return new CreateFailure(problem.message, problem.field)
  return new CreateFailure(/[가-힣]/.test(error.message) ? error.message : '앱을 만들지 못했어요. 입력한 내용은 그대로 있으니 확인하고 다시 시도하세요.')
}

/**
 * Makes the app with everything it needs, or nothing at all: when a step fails, what the steps before it made is taken
 * back. The app is switched on last, because that is when people are told about it.
 */
export async function createApplication(
  method: Method,
  type: ClientType,
  draft: NewApplication,
  {
    mayClearRules,
    call = apiFetch,
    putIcon = uploadApplicationIcon,
  }: {
    /** Only a full administrator may delete access rules; an app administrator can only change who they are for. */
    mayClearRules: boolean
    call?: Call
    putIcon?: (slug: string, file: File) => Promise<void>
  },
): Promise<CreatedApplication> {
  const post = (path: string, body?: unknown, verb = 'POST') => call<Record<string, unknown>>(path, { method: verb, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
  const app = `/api/admin/applications/${draft.slug}`
  const undo = async (steps: () => Promise<unknown>, failure: CreateFailure) => {
    try {
      await steps()
      return failure
    } catch {
      return new CreateFailure(`${failure.message} 만들다 만 연동 정보(${draft.slug})가 서버에 남았을 수 있어요. 앱 목록에서 확인하세요.`, failure.field)
    }
  }

  const request = providerRequest(method, type, draft)
  let provider: Registered | null = null
  if (request) {
    try {
      provider = registered(method, request.path, await post(request.path, request.body))
    } catch (error) {
      throw createFailure(error, 'provider', method)
    }
  }

  try {
    await post('/api/admin/applications', applicationBody(method, draft, provider?.binding ?? null))
  } catch (error) {
    throw await undo(async () => {
      // An answer that got lost may still have made the app. It is ours only when it points at our registration.
      if (error instanceof NetworkError) {
        const stored = await call<{ application: { binding: string | null } }>(app).catch((cause: unknown) => {
          if (cause instanceof ApiError && cause.status === 404) return null
          throw cause
        })
        if (stored && provider && stored.application.binding === provider.binding) return post(app, undefined, 'DELETE')
        if (stored && !provider) throw error
      }
      return provider ? post(provider.remove, undefined, 'DELETE') : null
    }, createFailure(error, 'application', method))
  }

  const later = method !== 'api' && draft.choice === 'later'
  let iconFailed = false
  try {
    // The server leaves the rules of a deleted app behind; one with the same identifier must not start with them.
    if (mayClearRules) {
      await post(`/api/admin/app-access-policies/${encodeURIComponent(`app:${draft.slug}`)}`, undefined, 'DELETE').catch((error: unknown) => {
        if (!(error instanceof ApiError && error.status === 404)) throw error
      })
    } else if (method !== 'api' && draft.choice !== 'groups') {
      const { mode } = await call<{ mode: string }>(`${app}/assignment`)
      if (mode === 'groups') await post(`${app}/assignment`, { mode: 'everyone' }, 'PUT')
    }
    if (method !== 'api' && draft.choice === 'groups') await post(`${app}/assignment`, { mode: 'groups', groups: draft.groups }, 'PUT')
    if (draft.icon) await putIcon(draft.slug, draft.icon).catch(() => { iconFailed = true })
    if (!later) await post(`${app}/enable`)
  } catch (error) {
    // Deleting the app takes its registration with it.
    throw await undo(() => post(app, undefined, 'DELETE'), createFailure(error, 'finish', method))
  }

  return {
    slug: draft.slug,
    name: draft.name.trim(),
    method,
    clientType: type,
    clientId: provider?.clientId ?? null,
    clientSecret: provider?.clientSecret ?? null,
    enabled: !later,
    logoutSet: Boolean((method === 'oidc' && draft.oidc.backchannelLogoutUri.trim()) || (method === 'saml' && draft.saml.sloUrl.trim())),
    iconFailed,
  }
}
