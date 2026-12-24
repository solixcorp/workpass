import { queryOptions, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { settingHarm, undoAction, type Harm, type SettingEntry } from '@/lib/admin-settings'
import { apiFetch } from '@/lib/api'
import { loginConfigQuery } from '@/lib/fingerprint'
import { koreanText } from '@/lib/governance'
import { enrollmentKey } from '@/lib/mfa'

type SettingsResponse = { settings: SettingEntry[] }

export const settingsQuery = queryOptions({
  queryKey: ['admin', 'settings'],
  queryFn: () => apiFetch<SettingsResponse>('/api/admin/settings'),
})

type Change = {
  /** Null clears what was stored, so the server's own value or the default applies again. */
  store: string | null
  /** What the control shows while this is saved. */
  shown: string
  done: string
  /** How to get back to what was there; absent for a change that is itself a step back. */
  undo?: { store: string | null; shown: string }
}

/**
 * One setting: its value, and the ways to change it. A change that can keep people out is asked about first
 * (`SettingConfirm` shows the question); the rest is saved at once and can be taken back in the toast.
 */
export function useSetting(entry: SettingEntry) {
  const queryClient = useQueryClient()
  const { key } = entry
  const [question, setQuestion] = useState<{ harm: Harm; change: Change } | null>(null)
  const [asking, setAsking] = useState(false)

  const save = useMutation({
    mutationKey: ['admin', 'setting', key],
    mutationFn: ({ store }: Change) =>
      store === null
        ? apiFetch(`/api/admin/settings/${key}`, { method: 'DELETE' })
        : apiFetch(`/api/admin/settings/${key}`, { method: 'PUT', body: JSON.stringify({ value: store }) }),
    onSuccess: async (_answer, change) => {
      // The toast is this setting's only one: a newer change takes the older 되돌리기 away with it.
      toast.success(change.done, {
        id: `setting-${key}`,
        action: change.undo ? undoAction(() => save.mutate({ ...change.undo!, done: '되돌렸어요.' })) : undefined,
      })
      const { store } = change
      if (store !== null) {
        queryClient.setQueryData(settingsQuery.queryKey, (data) =>
          data && {
            ...data,
            settings: data.settings.map((setting) => (setting.key === key ? { ...setting, value: store, source: 'admin' as const, updatedAt: new Date().toISOString() } : setting)),
          },
        )
      }
      if (key.startsWith('organization.') || key.startsWith('login.')) void queryClient.invalidateQueries({ queryKey: loginConfigQuery.queryKey })
      if (key.startsWith('mfa.')) void queryClient.invalidateQueries({ queryKey: enrollmentKey })
      await queryClient.invalidateQueries({ queryKey: settingsQuery.queryKey })
    },
    onError: (cause, change) => {
      if (!change.undo) toast.error(koreanText(cause, '되돌리지 못했어요.'), { id: `setting-${key}` })
    },
  })

  function apply(change: Change) {
    const harm = change.shown === entry.value ? null : settingHarm(key, change.shown)
    if (!harm) return save.mutate(change)
    setQuestion({ harm, change })
    setAsking(true)
  }

  const undo = { store: entry.source === 'admin' ? entry.value : null, shown: entry.value }
  return {
    entry,
    value: save.isPending ? save.variables.shown : entry.value,
    saving: save.isPending,
    error: save.error && !save.isPending ? koreanText(save.error, '저장하지 못했어요. 잠시 후 다시 시도하세요.') : null,
    clearError: () => save.reset(),
    change: (value: string, done: string) => apply({ store: value, shown: value, done, undo }),
    reset: (done: string) => apply({ store: null, shown: entry.default, done, undo }),
    question,
    asking,
    answer: (yes: boolean) => {
      setAsking(false)
      if (yes && question) save.mutate(question.change)
    },
  }
}

export type Setting = ReturnType<typeof useSetting>

/** Which codes can be sent now. Null while it is not known, so nothing is claimed about it. */
export function useDeliveryState(): { email: boolean; sms: boolean } | null {
  const { data } = useQuery({
    queryKey: ['admin', 'delivery'],
    queryFn: () => apiFetch<{ email: { available: boolean }; smsOtp: { available: boolean } }>('/api/admin/delivery'),
  })
  return data ? { email: data.email.available, sms: data.smsOtp.available } : null
}
