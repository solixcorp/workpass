import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch } from './api'

export type Notification = {
  id: string
  kind: string
  title: string
  body: string
  link: string | null
  createdAt: string
  readAt: string | null
}

export const notificationsQuery = queryOptions({
  queryKey: ['me', 'notifications'],
  queryFn: () => apiFetch<{ notifications: Notification[]; unread: number }>('/api/me/notifications'),
  refetchInterval: 60_000,
})

/** The read call takes this many ids at a time and ignores the rest. */
const READ_AT_ONCE = 50

/** Marks these notifications read, or every one. */
export async function readNotifications(ids?: readonly string[]) {
  const read = (body: object) => apiFetch('/api/me/notifications/read', { method: 'POST', body: JSON.stringify(body) })
  if (!ids) return read({})
  for (let at = 0; at < ids.length; at += READ_AT_ONCE) await read({ ids: ids.slice(at, at + READ_AT_ONCE) })
}

/** The profile fields an administrator may close to self-service edits. */
export type SelfEditField = 'name' | 'phoneNumber' | 'telegramUsername' | 'picture' | 'email' | 'username'

export type MyProfile = {
  name: string
  email: string
  login: string
  phoneNumber: string | null
  phoneVerified: boolean
  smsAvailable: boolean
  twoFactorEnabled: boolean
  telegramUsername: string | null
  /** The picture's URL, or null. Absent on a backend without profile pictures: no picture. */
  picture?: string | null
  /** Absent on a backend without the self-service lock, and its `picture` key without profile pictures: open. */
  editable?: Partial<Record<SelfEditField, boolean>>
  fields: { title: string | null; department: string | null; organization: string | null; manager: string | null }
}

export const canEditOwn = (profile: MyProfile, field: SelfEditField) => profile.editable?.[field] ?? (field !== 'email' && field !== 'username')

/** The save was refused because an administrator closed the field after the page loaded. */
export function isFieldLocked(error: unknown) {
  return error instanceof ApiError && error.status === 403 && (error.body as { reason?: unknown } | null)?.reason === 'field_locked'
}

export const myProfileQuery = queryOptions({
  queryKey: ['me', 'profile'],
  queryFn: () => apiFetch<MyProfile>('/api/me/profile'),
})

export type ActivityCategory = 'password_changed' | 'suspicious_sign_in' | 'sign_in_step_added' | 'sign_in_step_removed' | 'suspicious_activity' | 'app_access_granted'

/** `logins` are the devices, not part of the list. `reportedAt` is when they said it was not them, also once the administrator has closed the report. */
export type MyActivity = {
  /** Only for a chosen period, when there was too much for one answer: nothing older than this is in it. */
  completeSince?: string | null
  logins: Array<{ loginId: string; device: string; os: string; lastAt: string; location: string | null; ip: string | null; count: number; reported: boolean; reportedAt?: string | null; current?: boolean; digestTag?: string | null }>
  events: Array<{
    id: string
    at: string
    type: string
    category?: ActivityCategory | null
    /** Of an access that was granted. */
    appName?: string | null
    outcome: string
    byAdministrator: boolean
    actor?: 'self' | 'administrator' | 'system' | 'link'
    reported?: boolean
    reportedAt?: string | null
    actorName?: string | null
    ip?: string | null
    place?: string | null
    device?: string | null
    detail?: string | null
  }>
}

/** The last 30 days. */
export const myActivityQuery = queryOptions({
  queryKey: ['me', 'activity'],
  queryFn: () => apiFetch<MyActivity>('/api/me/activity'),
})

/** What happened between two instants (`to` not included). Read again together with the one above. */
export const periodActivityQuery = ({ from, to }: { from: string; to: string }) =>
  queryOptions({
    queryKey: ['me', 'activity', from, to],
    queryFn: () => apiFetch<MyActivity>(`/api/me/activity?${new URLSearchParams({ from, to })}`),
  })

/** The activity they said was theirs, and when the password was last changed. */
export const securityStateQuery = queryOptions({
  queryKey: ['me', 'security-state'],
  queryFn: () => apiFetch<{ confirmedActivity: string[]; passwordChangedAt: string | null }>('/api/me/security-state'),
})

export type NotificationCategory = 'security' | 'apps' | 'requests'

export type PagedNotification = Notification & { category: NotificationCategory }

export type NotificationPage = {
  notifications: PagedNotification[]
  unread: number
  total: number
  page: number
  limit: number
}

export type NotificationPreferences = {
  categories: Array<{ id: NotificationCategory; label: string; description: string; enabled: boolean; locked: boolean }>
}

export const notificationPreferencesQuery = queryOptions({
  queryKey: ['me', 'notification-preferences'],
  queryFn: () => apiFetch<NotificationPreferences>('/api/me/notification-preferences'),
})
