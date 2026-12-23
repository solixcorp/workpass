import { queryOptions, useMutation, useQueryClient, type QueryKey } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { apiFetch } from '@/lib/api'
import { errorText, type Draft, type Failure, type KnownAnswers } from './connection-rules'

/**
 * Turning on, turning off and deleting one row of a connection list, with the same words in every tab.
 * `object` carries its particle: '제공자를' gives "제공자를 켰어요."
 */
export function useItemActions<T extends { enabled: boolean | number }>({
  object,
  path,
  refresh,
  known,
}: {
  object: string
  path: (item: T) => string
  refresh: QueryKey[]
  known?: KnownAnswers
}) {
  const queryClient = useQueryClient()
  const [deleting, setDeleting] = useState<T | null>(null)
  const reload = () => Promise.all(refresh.map((queryKey) => queryClient.invalidateQueries({ queryKey })))

  const toggle = useMutation({
    mutationFn: ({ item, enabled }: { item: T; enabled: boolean }) => apiFetch(`${path(item)}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: (_, { enabled }) => toast.success(`${object} ${enabled ? '켰어요.' : '껐어요.'}`),
    onError: (error, { enabled }) => toast.error(errorText(error, `${object} ${enabled ? '켜지' : '끄지'} 못했어요. 다시 시도해 주세요.`, known)),
    onSettled: reload,
  })
  const remove = useMutation({
    mutationFn: (item: T) => apiFetch(path(item), { method: 'DELETE' }),
    onSuccess: () => toast.success(`${object} 삭제했어요.`),
    onError: (error) => toast.error(errorText(error, `${object} 삭제하지 못했어요. 다시 시도해 주세요.`, known)),
    onSettled: () => {
      setDeleting(null)
      return reload()
    },
  })

  return {
    reload,
    pending: toggle.isPending || remove.isPending,
    toggle: (item: T, enabled: boolean) => toggle.mutate({ item, enabled }),
    deleting,
    askDelete: setDeleting,
    removing: remove.isPending,
    remove: () => deleting && remove.mutate(deleting),
  }
}

/** Saving a form: what a rule refuses stays in the dialog, and so does what the server refuses. */
export function useFormSave<Result = unknown>({
  path,
  method,
  done,
  fallback,
  known,
  onSaved,
}: {
  path: string
  method: 'POST' | 'PUT'
  done: string
  fallback: string
  known?: KnownAnswers
  onSaved: (result: Result) => unknown
}) {
  const [failure, setFailure] = useState<Failure | null>(null)
  const save = useMutation({
    mutationFn: (body: object) => apiFetch<Result>(path, { method, body: JSON.stringify(body) }),
    onSuccess: async (result) => {
      toast.success(done)
      await onSaved(result)
    },
    onError: (error) => setFailure({ message: errorText(error, fallback, known) }),
  })
  return {
    failure,
    pending: save.isPending,
    submit: (draft: Draft<object>) => {
      setFailure(draft.ok ? null : draft.failure)
      if (draft.ok) save.mutate(draft.body)
    },
  }
}

/** What is wrong with this field, until its value changes: a corrected field must not stay red. */
export function useFieldMessage(failure: Failure | null, id: string, value: unknown): string | null {
  const [refused, setRefused] = useState({ failure, value })
  if (refused.failure !== failure) setRefused({ failure, value })
  return failure?.field === id && refused.value === value ? failure.message : null
}

export type NamedGroup = { id: string; name: string }

/** Every group by name; the server hands them out a hundred at a time. */
export const allGroupsQuery = queryOptions({
  queryKey: ['admin', 'groups', 'every'],
  queryFn: async () => {
    const groups: NamedGroup[] = []
    let cursor: string | null = null
    do {
      const page: { groups: NamedGroup[]; nextCursor?: string | null } = await apiFetch(
        `/api/admin/directory-groups?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
      )
      groups.push(...page.groups)
      cursor = page.nextCursor ?? null
    } while (cursor)
    return groups.sort((a, b) => a.name.localeCompare(b.name, 'ko'))
  },
})

export type OidcApp = { clientId: string; name: string }

/** Apps that sign in with OIDC or call APIs, by the client ID their tokens are issued to. */
export const oidcAppsQuery = queryOptions({
  queryKey: ['admin', 'applications', 'oidc-apps'],
  queryFn: async () => {
    const { applications } = await apiFetch<{ applications: Array<{ name: string; protocol: string; binding: string | null }> }>('/api/admin/applications')
    return applications.flatMap((app): OidcApp[] => (app.protocol === 'oidc' && app.binding ? [{ clientId: app.binding, name: app.name }] : []))
  },
})
