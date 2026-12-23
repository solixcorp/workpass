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
