import { queryOptions, useQueries } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { ApiError, apiFetch } from '@/lib/api'

/** The server's own words when they are Korean; some routes still answer in English. */
export function serverText(cause: unknown, fallback: string): string {
  return cause instanceof Error && /[가-힣]/.test(cause.message) ? cause.message : fallback
}

/** One value of the address (`?tab=rules`), so a tab or a chosen group survives a reload and the back button. */
export function useUrlValue(name: string): [string | undefined, (next: string | undefined) => void] {
  const search = useSearch({ strict: false }) as Record<string, unknown>
  const navigate = useNavigate()
  const value = search[name]
  return [
    typeof value === 'string' ? value : undefined,
    (next) => void navigate({ to: '.', search: ((previous: Record<string, unknown>) => ({ ...previous, [name]: next })) as never, replace: true, resetScroll: false }),
  ]
}

export type Group = { id: string; name: string; description: string; createdAt: string; memberCount?: number }
export const groupRulesKey = ['admin', 'group-rules'] as const
export const adminRolesKey = ['admin', 'delegated-roles'] as const

export type GroupMember = { userId: string; grantedBy: string; grantedAt: string }
export type GroupDetail = { group: Group; members: GroupMember[] }

/** The member list stops here (src/admin/directory.ts). */
export const MEMBER_LIMIT = 500

/** Every group, by name. The server hands them out a hundred at a time. */
export const directoryGroupsQuery = queryOptions({
  queryKey: ['admin', 'groups'],
  queryFn: async () => {
    const groups: Group[] = []
    let cursor: string | null = null
    do {
      const page: { groups: Group[]; nextCursor: string | null } = await apiFetch(
        `/api/admin/directory-groups?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
      )
      groups.push(...page.groups)
      cursor = page.nextCursor
    } while (cursor)
    return { groups: groups.sort((a, b) => a.name.localeCompare(b.name, 'ko')) }
  },
})

export const groupDetailQuery = (id: string | null) =>
  queryOptions({
    queryKey: ['admin', 'group', id],
    enabled: id !== null,
    queryFn: () => apiFetch<GroupDetail>(`/api/admin/directory-groups/${id}`),
  })

export type PersonDetail = {
  user: {
    id: string
    name: string
    email: string
    username: string | null
    roles: string[]
    active: boolean
    lockedDown: boolean
    emailVerified: boolean
    phoneNumber: string | null
    picture?: string | null
    twoFactorEnabled: boolean
    createdAt: string
    lastLoginAt: string | null
    openReports: number
  }
}
export type Person = PersonDetail['user']

/** A group's members come back as ids only, so each name is its own request: a few at a time. */
const AT_ONCE = 6
let running = 0
const waiting: Array<() => void> = []
async function inTurn<T>(work: () => Promise<T>): Promise<T> {
  if (running >= AT_ONCE) await new Promise<void>((resolve) => waiting.push(resolve))
  else running++
  try {
    return await work()
  } finally {
    // The place goes straight to the next one waiting.
    const next = waiting.shift()
    if (next) next()
    else running--
  }
}

/** The same entry as the person's own page reads (`useUserData(id, 'detail')`). */
const personQuery = (id: string) =>
  queryOptions({
    queryKey: ['admin', 'users', 'detail', id, 'detail'],
    queryFn: () => inTurn(() => apiFetch<PersonDetail>(`/api/admin/users/${encodeURIComponent(id)}/detail`)),
    staleTime: 60_000,
    retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 1,
  })

type PersonResult = { data: PersonDetail | undefined; isPending: boolean }
const collect = (results: PersonResult[]) => ({
  people: new Map(results.flatMap(({ data }) => (data ? [[data.user.id, data.user] as const] : []))),
  pending: results.filter((result) => result.isPending).length,
})

/** Names and state for these ids. Pass none for a role that may not read users. */
export function usePeople(ids: readonly string[]): { people: ReadonlyMap<string, Person>; pending: number } {
  return useQueries({ queries: ids.map(personQuery), combine: collect })
}

/**
 * Ends every session of one person through the one-by-one route, for roles that may not use the
 * all-at-once call (`/api/auth/admin/*` takes the full administrator only). The list holds the newest 50.
 */
export async function endAllSessions(userId: string): Promise<void> {
  const base = `/api/admin/users/${encodeURIComponent(userId)}`
  for (let round = 0; round < 20; round++) {
    const { sessions } = await apiFetch<{ sessions: Array<{ id: string; current?: boolean }> }>(`${base}/devices`)
    const open = sessions.filter((session) => !session.current)
    if (!open.length) return
    await Promise.all(
      open.map((session) =>
        inTurn(() => apiFetch(`${base}/sessions/${encodeURIComponent(session.id)}`, { method: 'DELETE' })).catch((cause: unknown) => {
          // Already gone is what was asked for.
          if (!(cause instanceof ApiError && cause.status === 404)) throw cause
        }),
      ),
    )
  }
}
