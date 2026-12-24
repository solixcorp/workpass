import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

export type Account = {
  id: string
  name: string
  displayName: string
  description: string
  kind: 'internal' | 'external'
  createdBy: string
  createdAt: string
  /** In the administrator's list only. */
  memberCount?: number
}

export type Membership = {
  role: 'admin' | 'member'
  grantedAt: string
  account: Account
  active: boolean
}

export const ROLE_LABELS: Record<Membership['role'], string> = {
  admin: '관리자',
  member: '멤버',
}

export const ORGANIZATION_KIND_LABELS: Record<Account['kind'], string> = {
  internal: '내부 조직',
  external: '외부 조직',
}

/** The organizations the signed-in person belongs to. */
export const membershipsQuery = queryOptions({
  queryKey: ['accounts'],
  queryFn: () => apiFetch<{ accounts: Membership[]; activeAccountId: string | null }>('/api/accounts'),
})

/** Every organization, for administrators. */
export const accountsQuery = queryOptions({
  queryKey: ['admin', 'accounts'],
  queryFn: () => apiFetch<{ accounts: Account[] }>('/api/admin/accounts?limit=100'),
  staleTime: 30_000,
})
