import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import type { Binding, NotificationRule, Policy } from '@/lib/policies'
import { freeName, targetRef, transportFor, type Target } from './policy-logic'

export const policiesKey = ['admin', 'policies'] as const
export const bindingsKey = ['admin', 'policy-bindings'] as const
export const rulesKey = ['admin', 'notification-rules'] as const

export const policiesQuery = queryOptions({
  queryKey: policiesKey,
  queryFn: async () => (await apiFetch<{ policies: Policy[] }>('/api/admin/policies')).policies,
})

export const bindingsQuery = queryOptions({
  queryKey: bindingsKey,
  queryFn: async () => (await apiFetch<{ bindings: Binding[] }>('/api/admin/policy-bindings')).bindings,
})

export const notificationRulesQuery = queryOptions({
  queryKey: rulesKey,
  queryFn: async () => (await apiFetch<{ rules: NotificationRule[] }>('/api/admin/notification-rules')).rules,
})

export const rulesOf = (bindings: readonly Binding[], rule: string) => bindings.filter((binding) => binding.target === 'notification_rule' && binding.targetRef === rule)

/**
 * Applies a policy somewhere, making the notice first when it is a new one. `any` says how an existing
 * notice with conditions of its own reads them from now on: one is enough, or all must hold. The server
 * reads that from the first connection.
 */
export async function applyPolicy(policyId: string, to: Target, existing: readonly Binding[], rules: readonly NotificationRule[], any = true) {
  if (to.target === 'none') return
  let ref = targetRef(to)
  if (to.target === 'notification_rule' && ref === 'new') {
    const transports = [transportFor(to.address)]
    const name = freeName('security-alerts', rules.map((rule) => rule.name))
    ref = (await apiFetch<{ rule: { id: string } }>('/api/admin/notification-rules', { method: 'POST', body: JSON.stringify({ name, transports }) })).rule.id
  }
  const there = existing.filter((binding) => binding.target === to.target && binding.targetRef === ref).sort((a, b) => a.orderIndex - b.orderIndex)
  const mode = to.target === 'notification_rule' && there.length ? (any ? 'any' : 'all') : (there[0]?.mode ?? 'all')
  if (there[0] && there[0].mode !== mode) await apiFetch(`/api/admin/policy-bindings/${there[0].id}`, { method: 'PATCH', body: JSON.stringify({ mode }) })
  const order = there.length ? Math.min(999, Math.max(...there.map((binding) => binding.orderIndex)) + 1) : 0
  await apiFetch('/api/admin/policy-bindings', { method: 'POST', body: JSON.stringify({ target: to.target, targetRef: ref, policyId, order, mode }) })
}
