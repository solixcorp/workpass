/*
 * The access rules of one app, as its page and the dialog that changes them read them.
 */
import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { launchUrlProblem } from '@/lib/application-form'
import { canHoldRules, gateSubject } from '@/lib/integrations'
import { frequencyText } from './mfa-frequency'

export type AccessPolicy = {
  subject: string
  allowedMethods: string
  sessionTtlSeconds: number | null
  bypassWindowSeconds: number
  enforcementMode: 'enforce' | 'observe'
  requireMfa: boolean
  /** Which second factors count for this app; empty means any the person has. */
  mfaMethods?: string[]
  /** How often it is asked for (mfa-frequency.ts); null is once per sign-in. */
  mfaMaxAgeSeconds?: number | null
  groups: string[]
  requiredAccount: string | null
}

export type PolicyApp = { slug: string; name: string; protocol: string; binding?: string | null; protected?: boolean }

export type MfaMethod = { id: string; label: string; enabledGlobally: boolean }

/** Used until the server says which methods exist and which are switched on. */
export const FALLBACK_MFA_METHODS: MfaMethod[] = [
  { id: 'totp', label: '인증 앱(TOTP)', enabledGlobally: true },
  { id: 'push', label: '휴대폰 승인', enabledGlobally: true },
  { id: 'hotp', label: '보안 토큰(HOTP)', enabledGlobally: true },
  { id: 'duo', label: 'Duo', enabledGlobally: true },
  { id: 'passkey', label: '패스키', enabledGlobally: true },
  { id: 'email', label: '이메일 코드', enabledGlobally: true },
  { id: 'sms', label: '문자(SMS) 코드', enabledGlobally: true },
]

/*
 * The portal reads the rules of the app, its sign-in gate those of its connection: both are kept the same, as
 * the assignment does. WorkPass's own gate lets people into WorkPass itself, so it is not touched from here.
 */
export function subjectsOf(app: PolicyApp) {
  const connection = app.protected ? null : gateSubject(app.protocol, app.binding)
  const gate = canHoldRules(connection) ? connection : null
  const location = app.protocol === 'swa' ? connection : ['oidc', 'saml', 'wsfed'].includes(app.protocol) ? gate : null
  return { portal: `app:${app.slug}`, connection, gate, location }
}

export function appAccessQuery(app: PolicyApp) {
  const { portal, gate } = subjectsOf(app)
  return queryOptions({
    queryKey: ['admin', 'app-policy', portal, gate],
    queryFn: async () => {
      const { policies, availableMfaMethods } = await apiFetch<{ policies: AccessPolicy[]; availableMfaMethods?: MfaMethod[] }>('/api/admin/app-access-policies')
      return {
        policy: policies.find((policy) => policy.subject === portal) ?? null,
        atGate: policies.find((policy) => policy.subject === gate) ?? null,
        methods: availableMfaMethods ?? FALLBACK_MFA_METHODS,
      }
    },
  })
}

/** What the two stored copies of an app's rules are compared by. */
export const rulesKeyOf = ({ allowedMethods, sessionTtlSeconds, enforcementMode, requireMfa, mfaMethods, mfaMaxAgeSeconds, groups, requiredAccount }: AccessPolicy) =>
  JSON.stringify([allowedMethods.split(',').sort(), sessionTtlSeconds, enforcementMode, requireMfa, [...(mfaMethods ?? [])].sort(), requireMfa ? (mfaMaxAgeSeconds ?? null) : null, [...groups].sort(), requiredAccount])

/** True when the app is shown under one set of rules and entered under another. */
export function rulesApart(app: PolicyApp, policy: AccessPolicy | null, atGate: AccessPolicy | null) {
  return subjectsOf(app).gate !== null && Boolean(policy || atGate) && (!policy || !atGate || rulesKeyOf(policy) !== rulesKeyOf(atGate))
}

const METHOD_LABELS: Record<string, string> = { password: '비밀번호', passkey: '패스키' }
const MFA_LABELS = new Map(FALLBACK_MFA_METHODS.map(({ id, label }) => [id, label]))

export function mfaSummary(methods: string[] = []) {
  return methods.map((method) => MFA_LABELS.get(method) ?? method).join(', ')
}

/** The sign-in conditions in a few words; who may open the app is told by its own row. */
export function conditionsSummary(policy: AccessPolicy | null): string {
  if (!policy) return '추가 조건 없음'
  const methods = policy.allowedMethods.split(',').filter(Boolean)
  const parts = [
    methods.length === 1 ? `${METHOD_LABELS[methods[0]!] ?? methods[0]} 로그인만` : null,
    policy.requireMfa ? `2차 인증 필수(${frequencyText(policy.mfaMaxAgeSeconds)})` : null,
    policy.requireMfa ? mfaSummary(policy.mfaMethods) : null,
    policy.sessionTtlSeconds ? `${Math.round(policy.sessionTtlSeconds / 60)}분까지` : null,
    policy.requiredAccount ? '지정한 계정의 멤버만' : null,
  ].filter(Boolean)
  if (!parts.length) return '추가 조건 없음'
  return `${parts.join(' · ')}${policy.enforcementMode === 'observe' ? ' (기록만, 막지 않아요)' : ''}`
}

/** Whether saving these rules can keep out someone who gets in today. */
export function tightens(before: AccessPolicy | null, after: AccessPolicy) {
  if (after.enforcementMode === 'observe') return false
  const methods = (policy: AccessPolicy) => policy.allowedMethods.split(',').filter(Boolean)
  const was = before && before.enforcementMode !== 'observe' ? before : null
  const allowed = methods(after)
  if ((was ? methods(was) : ['password', 'passkey']).some((method) => !allowed.includes(method))) return true
  if (after.requireMfa) {
    if (!was?.requireMfa) return true
    const now = after.mfaMethods ?? []
    const then = was.mfaMethods ?? []
    if (now.length && (!then.length || then.some((method) => !now.includes(method)))) return true
  }
  return after.sessionTtlSeconds !== null && (was?.sessionTtlSeconds == null || after.sessionTtlSeconds < was.sessionTtlSeconds)
}

/** Whether a change of who may open the app takes it away from someone. */
export function narrows(before: { mode: string; groups: string[] }, after: { mode: string; groups: string[] }) {
  if (after.mode !== 'groups') return false
  return before.mode !== 'groups' || before.groups.some((group) => !after.groups.includes(group))
}

/** What the app's address is called, by what opening it in the portal does. */
export const ADDRESS_LABELS: Record<string, string> = {
  oidc: '로그인 시작 주소',
  saml: '포털에서 열 주소',
  wsfed: '포털에서 열 주소',
  swa: '로그인 화면 주소',
  bookmark: '링크 주소',
}

/** Why the address cannot be saved: the server's rule, and that a link or a password form is nothing without it. */
export function addressProblem(app: { protocol: string; binding?: string | null; launchUrl: string | null }, value: string): string | null {
  const url = value.trim()
  if (!url) return app.protocol === 'bookmark' || (app.protocol === 'swa' && app.launchUrl) ? '주소를 넣으세요. 없으면 포털에서 이 앱을 열 수 없어요.' : null
  const problem = launchUrlProblem(url)
  if (problem) return problem
  return app.protocol === 'swa' && app.binding && new URL(url).origin !== new URL(app.binding).origin
    ? `등록한 사이트(${app.binding})의 주소만 넣을 수 있어요. 다른 사이트는 앱을 새로 만드세요.`
    : null
}
