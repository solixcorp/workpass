import type { AuthSession } from './auth-client'

export const DELEGATED_ROLE_LABELS = {
  auditor: '감사 전용 (Auditor)',
  helpdesk: '사용자 지원 (Helpdesk)',
  app_admin: '앱 관리자 (App Admin)',
} as const

export function parseRoles(role: unknown): string[] {
  return typeof role === 'string' ? role.split(',').map((part) => part.trim()).filter(Boolean) : []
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
  if (roles.includes('auditor') && ['/admin/users', '/admin/groups', '/admin/applications', '/admin/access-requests', '/admin/audit', '/admin/policies', '/admin/integrations'].some(matches)) return true
  if (roles.includes('helpdesk') && ['/admin/users', '/admin/groups', '/admin/access-requests'].some(matches)) return true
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
  if (roles.includes('auditor') && read && under(path, ['audit', 'audit-events', 'usage', 'usage-snapshot', 'overview', 'users', 'directory-groups', 'applications', 'policies', 'integrations/status', 'access-requests', 'admin-roles'])) return true
  if (roles.includes('helpdesk')) {
    if (read && under(path, ['overview', 'users', 'directory-groups', 'access-requests'])) return true
    if (method === 'POST' && /^\/api\/admin\/users\/[^/]+\/(activation-link|unban|mfa\/[^/]+(?:\/[^/]+)*)$/.test(path)) return true
    if (method === 'DELETE' && /^\/api\/admin\/users\/[^/]+\/(?:mfa\/[^/]+(?:\/[^/]+)*|sessions(?:\/[^/]+)?)$/.test(path)) return true
  }
  if (roles.includes('app_admin')) {
    if (read && under(path, ['overview', 'directory-groups', 'integrations/status'])) return true
    if ([...READ, 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && under(path, ['applications', 'oidc-clients', 'oauth-client-security', 'saml', 'saml-service-providers', 'wsfed', 'wsfed-relying-parties', 'swa', 'swa-applications', 'swa-revocations', 'logout-approvals', 'claim-release-policies'])) return true
  }
  return false
}

/** A delegated administrator may not change the account of anyone who holds an administrator role. */
export function canChangeUser(session: Session, target: { role?: string | null }): boolean {
  return isSuperAdmin(session) || !parseRoles(target.role).some((role) => role === 'admin' || role in DELEGATED_ROLE_LABELS)
}
