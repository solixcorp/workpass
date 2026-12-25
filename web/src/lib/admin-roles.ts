import type { AuthSession } from './auth-client'

export const DELEGATED_ROLE_LABELS = {
  auditor: '감사 전용 관리자',
  helpdesk: '사용자 지원 관리자',
  app_admin: '앱 관리자',
} as const

export type DelegatedRole = keyof typeof DELEGATED_ROLE_LABELS
export const DELEGATED_ROLES = Object.keys(DELEGATED_ROLE_LABELS) as DelegatedRole[]
/** Every administrator role by the name the screens use. */
export const ADMIN_ROLE_LABELS: Record<string, string> = { admin: '최고 관리자', ...DELEGATED_ROLE_LABELS }

/** What each role may do, as the server's rules have it (`canCallAdminApi` below). */
export const ADMIN_ROLE_DESCRIPTIONS: Record<'admin' | DelegatedRole, string> = {
  admin: '모든 관리 기능을 쓰고, 다른 사람에게 관리자 역할을 줄 수 있어요.',
  auditor: '사용자, 그룹, 앱, 정책, 접근 요청, 감사 로그를 볼 수 있어요. 앱이 받은 항목의 이름을 볼 수 있어요. 아무것도 바꿀 수 없어요.',
  helpdesk: '일반 사용자에게 비밀번호 설정 링크를 보내고, 2차 인증을 초기화하고, 세션을 끝낼 수 있어요. 관리자 계정은 바꿀 수 없어요.',
  app_admin: '앱을 등록하고, 로그인 연동과 앱에 보내는 항목을 관리할 수 있어요. 앱 사용 집계와 전달한 항목 이름을 볼 수 있어요. 사용자 계정은 볼 수 없어요.',
}

export function parseRoles(role: unknown): string[] {
  return typeof role === 'string' ? role.split(',').map((part) => part.trim()).filter(Boolean) : []
}

/** The administrator roles in a stored role list, by name, the highest first; none for an ordinary user. */
export function adminRoleNames(role: unknown): string[] {
  const held = parseRoles(role)
  return Object.keys(ADMIN_ROLE_LABELS).filter((name) => held.includes(name)).map((name) => ADMIN_ROLE_LABELS[name]!)
}

type Session = AuthSession | null | undefined
const sessionRoles = (session: Session) => parseRoles((session?.user as { role?: unknown } | undefined)?.role)
export function isSuperAdmin(session: Session): boolean { return sessionRoles(session).includes('admin') }
export function canOpenAdminConsole(session: Session): boolean {
  return sessionRoles(session).some((role) => ['admin', 'auditor', 'helpdesk', 'app_admin'].includes(role))
}
export function canViewAdminNavPath(session: Session, path: string): boolean {
  const roles = sessionRoles(session)
  if (roles.includes('admin')) return true
  const matches = (base: string) => path === base || path.startsWith(`${base}/`)
  if (path === '/admin') return canOpenAdminConsole(session)
  if (roles.includes('auditor') && ['/admin/users', '/admin/groups', '/admin/applications', '/admin/access-requests', '/admin/audit', '/admin/policies', '/admin/integrations', '/admin/network'].some(matches)) return true
  if (roles.includes('helpdesk') && ['/admin/users', '/admin/groups', '/admin/access-requests', '/admin/network'].some(matches)) return true
  return roles.includes('app_admin') && ['/admin/groups', '/admin/applications', '/admin/integrations'].some(matches)
}

const READ = ['GET', 'HEAD']
const under = (path: string, bases: string[]) => bases.some((base) => path === `/api/admin/${base}` || path.startsWith(`/api/admin/${base}/`))

/**
 * Whether the server would take this administrator request, so a screen can leave out what would only answer 403.
 * The same rules as `canAccessAdminSurface` (src/security/delegated-rbac.ts), which still decides;
 * tests/web/admin-roles.test.ts holds the two together. `path` has no query.
 */
export function canCallAdminApi(session: Session, method: string, path: string): boolean {
  const roles = sessionRoles(session)
  if (roles.includes('admin')) return true
  const read = READ.includes(method)
  if (/^\/api\/admin\/applications\/[^/]+\/(?:usage|log|disclosures)\/?$/.test(path)) {
    return read && (roles.includes('auditor') || roles.includes('app_admin'))
  }
  if (roles.includes('auditor') && read && under(path, ['audit', 'audit-events', 'usage', 'usage-snapshot', 'overview', 'users', 'directory-groups', 'applications', 'policies', 'integrations/status', 'access-requests', 'admin-roles', 'network'])) return true
  if (roles.includes('helpdesk')) {
    if (read && under(path, ['overview', 'users', 'directory-groups', 'access-requests', 'network'])) return true
    if (method === 'POST' && /^\/api\/admin\/network\/[^/]+\/(?:refresh|ping)$/.test(path)) return true
    if (method === 'POST' && /^\/api\/admin\/users\/[^/]+\/(activation-link|unban|mfa\/[^/]+(?:\/[^/]+)*)$/.test(path)) return true
    if (method === 'DELETE' && /^\/api\/admin\/users\/[^/]+\/(?:mfa\/[^/]+(?:\/[^/]+)*|sessions(?:\/[^/]+)?)$/.test(path)) return true
  }
  if (roles.includes('app_admin')) {
    if (read && under(path, ['overview', 'directory-groups', 'integrations/status'])) return true
    if ([...READ, 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && under(path, ['applications', 'oidc-clients', 'oauth-client-security', 'saml', 'saml-service-providers', 'wsfed', 'wsfed-relying-parties', 'swa', 'swa-applications', 'swa-revocations', 'oidc-logout-approvals', 'claim-release-policies'])) return true
  }
  return false
}

/** A delegated administrator may not change the account of anyone who holds an administrator role. */
export function canChangeUser(session: Session, target: { role?: string | null }): boolean {
  return isSuperAdmin(session) || !parseRoles(target.role).some((role) => role === 'admin' || role in DELEGATED_ROLE_LABELS)
}
