/** What became of a request, in words for the person who made it. */
import type { AccessRequest } from '@/lib/access-requests'
import type { StagedRequest } from '@/lib/certifications'
import { formatWhen } from '@/lib/format'

export type RequestState = { label: string; tone: 'success' | 'info' | 'secondary' | 'destructive'; line: string }
type Options = { now?: number; timeZone?: string }

/** "12월 3일에", but "어제" and not "어제에". */
function whenOf(value: string, options: Options): string {
  const when = formatWhen(value, options)
  return when === '어제' ? when : `${when}에`
}

/** An approval keeps its status after the time it was given for; the person has lost the access all the same. */
function approved(until: string | null, options: Options): RequestState {
  if (until && Date.parse(until) <= (options.now ?? Date.now())) return { label: '기간 끝남', tone: 'secondary', line: `${whenOf(until, options)} 끝났어요. 더 필요하면 다시 요청하세요.` }
  return { label: '승인됨', tone: 'success', line: until ? `${formatWhen(until, options)}까지 쓸 수 있어요.` : '지금 쓸 수 있어요.' }
}

const ENDED = {
  denied: { label: '거절됨', tone: 'destructive', verb: '거절됐어요' },
  cancelled: { label: '취소함', tone: 'secondary', verb: '취소했어요' },
  revoked: { label: '회수됨', tone: 'secondary', verb: '회수됐어요' },
} as const

function ended(status: keyof typeof ENDED, at: string, options: Options): RequestState {
  const { label, tone, verb } = ENDED[status]
  return { label, tone, line: `${whenOf(at, options)} ${verb}.` }
}

const unanswered = (line: string): RequestState => ({ label: '답 없이 닫힘', tone: 'secondary', line })

export function requestState(request: Pick<AccessRequest, 'status' | 'grantedExpiresAt' | 'pendingExpiresAt' | 'decidedAt' | 'createdAt'>, options: Options = {}): RequestState {
  if (request.status === 'pending') return { label: '검토 중', tone: 'info', line: `답을 기다려요. ${formatWhen(request.pendingExpiresAt, options)}까지 답이 없으면 닫혀요.` }
  if (request.status === 'approved') return approved(request.grantedExpiresAt, options)
  if (request.status === 'lapsed') return unanswered('검토할 수 있는 시간이 지났어요. 필요하면 다시 요청하세요.')
  return ended(request.status, request.decidedAt ?? request.createdAt, options)
}

export function stagedState(request: Pick<StagedRequest, 'status' | 'currentStage' | 'grantedExpiresAt' | 'decidedAt' | 'createdAt'>, options: Options = {}): RequestState {
  if (request.status === 'pending') return { label: '검토 중', tone: 'info', line: `${request.currentStage + 1}단계 승인을 기다려요.` }
  if (request.status === 'approved') return approved(request.grantedExpiresAt, options)
  if (request.status === 'expired') return unanswered('기한이 지났어요. 필요하면 다시 요청하세요.')
  return ended(request.status, request.decidedAt ?? request.createdAt, options)
}
