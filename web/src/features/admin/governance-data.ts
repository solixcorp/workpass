import { queryOptions, useQueries, useQuery } from '@tanstack/react-query'
import type { PickedPerson } from '@/features/audit/person-picker'
import { ApiError, apiFetch } from '@/lib/api'
import { appSubject } from '@/lib/governance'
import { useAdminAccess } from '@/lib/use-admin-access'

const personQuery = (id: string) =>
  queryOptions({
    queryKey: ['admin', 'person', id],
    queryFn: async (): Promise<PickedPerson | null> => {
      try {
        const { user } = await apiFetch<{ user: PickedPerson }>(`/api/admin/users/${encodeURIComponent(id)}/detail`)
        return { id: user.id, name: user.name, email: user.email }
      } catch (error) {
        // The account is gone; the record that names it stays.
        if (error instanceof ApiError && error.status === 404) return null
        throw error
      }
    },
    staleTime: 5 * 60_000,
    retry: false,
  })

export type PersonText = { name: string; email: string | null }

/** Names for the user ids a list holds. Until one is known (or may not be read), the start of the id stands in. */
export function usePeople(ids: readonly string[]): (id: string) => PersonText {
  const { can } = useAdminAccess()
  const unique = [...new Set(ids)]
  const results = useQueries({ queries: unique.map((id) => ({ ...personQuery(id), enabled: can('GET', '/api/admin/users/id/detail') })) })
  const known = new Map(unique.map((id, index) => [id, results[index]?.data]))
  return (id) => {
    const person = known.get(id)
    if (person === null) return { name: '삭제된 사용자', email: null }
    return person ?? { name: `ID ${id.slice(0, 8)}`, email: null }
  }
}

type Group = { id: string; name: string }

/** Every group, whatever their number: the server hands them out a hundred at a time. */
export const groupNamesQuery = queryOptions({
  queryKey: ['admin', 'group-names'],
  queryFn: async () => {
    const groups: Group[] = []
    let cursor: string | null = null
    do {
      const page: { groups: Group[]; nextCursor: string | null } = await apiFetch(`/api/admin/directory-groups?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`)
      groups.push(...page.groups.map(({ id, name }) => ({ id, name })))
      cursor = page.nextCursor
    } while (cursor)
    return groups.sort((a, b) => a.name.localeCompare(b.name, 'ko'))
  },
  staleTime: 30_000,
})

export function useGroupNames(): ReadonlyMap<string, string> {
  const { can } = useAdminAccess()
  const { data } = useQuery({ ...groupNamesQuery, enabled: can('GET', '/api/admin/directory-groups') })
  return new Map(data?.map((group) => [group.id, group.name]))
}

export type AppRow = { id: string; slug: string; name: string; protocol: string; binding: string | null }
export const appRowsQuery = queryOptions({
  queryKey: ['admin', 'application-rows'],
  queryFn: async () => (await apiFetch<{ applications: AppRow[] }>('/api/admin/applications')).applications,
  staleTime: 30_000,
})

/** What a policy subject (`app:wiki`, `oidc:…`, `group:…`) is called; null when it is not known here. */
export function useSubjectNames(): (subject: string) => string | null {
  const { can } = useAdminAccess()
  const apps = useQuery({ ...appRowsQuery, enabled: can('GET', '/api/admin/applications') })
  const groups = useGroupNames()
  return (subject) => {
    if (subject.startsWith('group:')) {
      const name = groups.get(subject.slice(6))
      return name ? `${name} 그룹` : groups.size ? '삭제된 그룹' : '그룹'
    }
    return apps.data?.find((app) => subject === `app:${app.slug}` || subject === appSubject(app))?.name ?? null
  }
}

export type Rule = {
  id: string
  name: string
  minReviewers: number
  minReviewersPerGroup: boolean
  notifyMode: 'all' | 'random'
  reviewerUsers: string[]
  reviewerGroups: string[]
}
export type Binding = {
  id: string
  subject: string
  ruleId: string
  pendingExpirySeconds: number
  maxGrantedExpirySeconds: number
  requesterUsers: string[]
  requesterGroups: string[]
}

export const rulesKey = ['admin', 'request-rules'] as const
export const bindingsKey = ['admin', 'request-bindings'] as const

export function useRules(enabled = true) {
  return useQuery({
    queryKey: rulesKey,
    enabled,
    queryFn: async () => (await apiFetch<{ rules: Rule[] }>('/api/admin/access-request-rules')).rules,
  })
}

export function useBindings(enabled = true) {
  return useQuery({
    queryKey: bindingsKey,
    enabled,
    queryFn: async () => (await apiFetch<{ bindings: Binding[] }>('/api/admin/access-request-bindings')).bindings,
  })
}

/** The server also answers 404 when a rule's reviewers or an app's requests were deleted along with it, so "not found" means it is gone. */
async function removeForGood(path: string): Promise<void> {
  try {
    await apiFetch(path, { method: 'DELETE' })
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 404)) throw error
  }
}
export const removeRule = (id: string) => removeForGood(`/api/admin/access-request-rules/${id}`)
export const removeBinding = (id: string) => removeForGood(`/api/admin/access-request-bindings/${id}`)

/** "Avery, Blair, Design 그룹": the first few by name, then how many more. */
export function namesOf(names: readonly string[], limit = 4): string {
  return names.length > limit ? `${names.slice(0, limit).join(', ')} 외 ${names.length - limit}` : names.join(', ')
}
