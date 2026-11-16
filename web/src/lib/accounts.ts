export type Account = {
  id: string
  name: string
  displayName: string
  description: string
  kind: 'internal' | 'external'
  createdBy: string
  createdAt: string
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
