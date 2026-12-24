import { apiFetch } from '@/lib/api'
import { formatDuration, subjectLabel, type AccessRequest, type Requester } from '@/lib/access-requests'
import { stagedLabel, type StagedQueue } from '@/lib/certifications'

/** A request waiting for my decision, whether one review closes it or it goes through several steps. */
export type Review = {
  id: string
  title: string
  requester: string
  justification: string
  createdAt: string
  /** "8시간 동안 요청" or "2단계 · 보안 담당 승인". */
  detail: string
  /** The step being decided, for a request with several. */
  stageIndex: number | null
}
export type ReviewDecision = 'approved' | 'denied'

const requesterName = (request: Requester) => request.userName || request.userEmail || '삭제된 사용자'

/** Both kinds in one list, the longest waiting first. */
export function mergeReviews(simple: ReadonlyArray<AccessRequest & Requester>, staged: Pick<StagedQueue, 'reviews' | 'options'> | undefined): Review[] {
  return [
    ...simple.map((request) => ({
      id: request.id,
      title: subjectLabel(request.subject, request.displayName),
      requester: requesterName(request),
      justification: request.justification,
      createdAt: request.createdAt,
      detail: `${formatDuration(request.requestedExpirySeconds)} 동안 요청`,
      stageIndex: null,
    })),
    ...(staged?.reviews ?? []).map((request) => ({
      id: request.id,
      title: stagedLabel(request, staged!.options),
      requester: requesterName(request),
      justification: request.justification,
      createdAt: request.createdAt,
      detail: `${request.currentStage + 1}단계 · ${request.stageName}`,
      stageIndex: request.currentStage,
    })),
  ].sort((a, b) => a.createdAt.localeCompare(b.createdAt))
}

export function reviewCall(review: Pick<Review, 'id' | 'stageIndex'>, decision: ReviewDecision, note: string): { path: string; body: Record<string, unknown> } {
  const text = note.trim() || undefined
  return review.stageIndex === null
    ? { path: `/api/access-requests/${review.id}/review`, body: { decision, note: text } }
    : // The step is named, so a decision meant for one step can never land on the next.
      { path: `/api/iga/staged-requests/${review.id}/decide`, body: { stageIndex: review.stageIndex, decision: decision === 'approved' ? 'approve' : 'deny', note: text } }
}

/** Records my decision; true when it settled the request, false when others still have to approve. */
export async function sendReview(review: Review, decision: ReviewDecision, note: string): Promise<boolean> {
  const { path, body } = reviewCall(review, decision, note)
  const result = await apiFetch<{ statusApplied?: string | null; request: { status: string } }>(path, { method: 'POST', body: JSON.stringify(body) })
  return review.stageIndex === null ? result.statusApplied !== null : result.request.status !== 'pending'
}
