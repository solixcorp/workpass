import { queryOptions, type QueryClient } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { subjectLabel, type Requester } from '@/lib/access-requests'

/** One person's access that the signed-in reviewer keeps or takes back. */
export type CertificationItem = {
  id: string
  campaignId: string
  campaignName: string
  description: string
  dueAt: string
  userEmail: string
  userName: string
  entitlementKind: 'group_member' | 'temporal_grant'
  /** The group's id, or `legacy:`/`staged:` and the id of the request that was approved. */
  entitlementRef: string
}
export type CertificationDecision = 'certified' | 'revoked'

/** A request that several people approve one after another. */
export type StagedRequest = {
  id: string
  subject: string
  requesterUserId: string
  justification: string
  currentStage: number
  status: 'pending' | 'approved' | 'denied' | 'cancelled' | 'expired' | 'revoked'
  grantedExpiresAt: string | null
  createdAt: string
  decidedAt: string | null
}
export type StagedReview = StagedRequest & Requester & { stageName: string }
export type StagedQueue = {
  options: Array<{ name: string; subject: string }>
  mine: StagedRequest[]
  reviews: StagedReview[]
}
export type ReviewInbox = { items: CertificationItem[]; staged: StagedQueue }

export const STAGED_STATUS_LABELS: Record<StagedRequest['status'], string> = {
  pending: '검토 중',
  approved: '승인됨',
  denied: '거절됨',
  cancelled: '취소됨',
  expired: '기한 지남',
  revoked: '회수됨',
}

/** What waits for the signed-in person beyond `/api/access-requests/reviews`: access reviews and staged approvals. */
export const reviewInboxQuery = queryOptions({
  queryKey: ['iga', 'review-inbox'],
  queryFn: async (): Promise<ReviewInbox> => {
    const [certifications, staged] = await Promise.all([
      apiFetch<{ items: CertificationItem[] }>('/api/iga/certifications'),
      apiFetch<StagedQueue>('/api/iga/staged-requests'),
    ])
    return { items: certifications.items, staged }
  },
  staleTime: 30_000,
})

/** The two kinds live in their own tables on the server, apart from the simple requests, so nothing is counted twice. */
export const countPending = (inbox: ReviewInbox) => inbox.items.length + inbox.staged.reviews.length

/** The number for the sidebar. It reads the same cache as the request page, so a decision there lowers it at once. */
export const pendingCertificationsQuery = queryOptions({ ...reviewInboxQuery, select: countPending })

/** Takes decided entries out of the cached inbox, before the server is asked again. */
export function dropFromInbox(queryClient: QueryClient, ids: Iterable<string>) {
  const gone = new Set(ids)
  queryClient.setQueryData<ReviewInbox>(reviewInboxQuery.queryKey, (inbox) => (inbox ? withoutDecided(inbox, gone) : inbox))
}

export function withoutDecided(inbox: ReviewInbox, gone: ReadonlySet<string>): ReviewInbox {
  return {
    items: inbox.items.filter((item) => !gone.has(item.id)),
    staged: { ...inbox.staged, reviews: inbox.staged.reviews.filter((request) => !gone.has(request.id)) },
  }
}

export type CampaignGroup = { id: string; name: string; description: string; dueAt: string; items: CertificationItem[] }

/** The items under the review they belong to, in the order the server sent them (the earliest due first). */
export function groupByCampaign(items: readonly CertificationItem[]): CampaignGroup[] {
  const groups = new Map<string, CampaignGroup>()
  for (const item of items) {
    const group = groups.get(item.campaignId)
    if (group) group.items.push(item)
    else groups.set(item.campaignId, { id: item.campaignId, name: item.campaignName, description: item.description, dueAt: item.dueAt, items: [item] })
  }
  return [...groups.values()]
}

/** What the person has. Only administrators can read group names, so anyone else gets the start of the group's id. */
export function accessLabel(item: Pick<CertificationItem, 'entitlementKind' | 'entitlementRef'>, groupNames: ReadonlyMap<string, string>): string {
  if (item.entitlementKind === 'temporal_grant') return '기간을 정한 접근 허용'
  const name = groupNames.get(item.entitlementRef)
  return name ? `${name} 그룹 멤버` : `그룹 멤버 (그룹 ID ${item.entitlementRef.slice(0, 8)})`
}

const DAY = 86_400_000

/** How long is left, counted in calendar days here. */
export function dueState(dueAt: string, now = new Date()): { text: string; tone: 'normal' | 'soon' | 'late' } {
  const due = new Date(dueAt)
  if (Number.isNaN(due.getTime())) return { text: '', tone: 'normal' }
  if (due <= now) return { text: '마감이 지났어요', tone: 'late' }
  const day = (date: Date) => Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()) / DAY
  const left = day(due) - day(now)
  return { text: left === 0 ? '오늘 마감' : left === 1 ? '내일 마감' : `${left}일 남음`, tone: left <= 3 ? 'soon' : 'normal' }
}

/** The approval line's own name; a line turned off since is no longer in the list, so its target stands in. */
export const stagedLabel = (request: Pick<StagedRequest, 'subject'>, options: StagedQueue['options']) =>
  options.find((option) => option.subject === request.subject)?.name ??
  (request.subject.startsWith('group:') ? `그룹 (ID ${request.subject.slice(6, 14)})` : subjectLabel(request.subject, null))
