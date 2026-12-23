import { ApiError } from '@/lib/api'

/** The server's own words when it answered in Korean, else ours. */
export const koreanText = (error: unknown, fallback: string) =>
  error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : fallback

/** The refusals src/iga and src/access write in English, in words an administrator can act on. */
const REFUSALS: Array<[RegExp, string]> = [
  [/workflow name or subject already exists/i, '같은 이름이나 같은 대상을 쓰는 결재선이 이미 있어요. 꺼 둔 결재선도 확인해 주세요.'],
  [/Group not found/i, '고른 그룹을 찾을 수 없어요. 목록을 새로 고친 뒤 다시 골라 주세요.'],
  [/stage order or approval quorum/i, '단계마다 결재할 사람이 필요한 승인 수보다 많거나 같아야 해요.'],
  [/public HTTPS ChatOps webhook/i, '웹훅 주소는 외부에서 열 수 있는 https:// 주소여야 해요.'],
  [/ChatOps secret/i, '서명 키는 32바이트 이상이어야 해요.'],
  [/Certification target not found/i, '고른 대상을 찾을 수 없어요. 목록을 새로 고친 뒤 다시 골라 주세요.'],
  [/Reviewer must be active/i, '검토자 계정이 꺼져 있어요. 다른 사람을 골라 주세요.'],
  [/future due date/i, '마감일은 지금보다 뒤여야 해요.'],
  [/No active campaign/i, '이미 끝난 검토예요.'],
  [/Invalid rule name/i, '이름은 영문, 숫자, 점, 밑줄, 하이픈만 쓸 수 있어요.'],
  [/UNIQUE constraint failed: request_rules\.name/i, '같은 이름의 규칙이 이미 있어요.'],
  [/already has a request rule binding/i, '이미 규칙이 연결된 앱이에요. 먼저 연결을 해제해 주세요.'],
  [/still bound to an application/i, '앱에 연결된 규칙이에요. 먼저 앱 연결을 해제해 주세요.'],
]
export function refusalText(error: unknown, fallback: string): string {
  if (!(error instanceof ApiError)) return fallback
  return REFUSALS.find(([pattern]) => pattern.test(error.message))?.[1] ?? koreanText(error, fallback)
}

/** What the server takes as the name of a rule or policy; null when it is fine. */
export const nameProblem = (name: string) => (/^[A-Za-z0-9_.-]{1,64}$/.test(name.trim()) ? null : '이름은 영문, 숫자, 점, 밑줄, 하이픈만 쓸 수 있어요.')

export type Prepared<T> = { error: string } | { error: null; body: T }
const problem = (error: string) => ({ error })

// Approval lines (src/iga/multi-stage-and-chatops.ts)

export type Workflow = {
  id: string
  name: string
  subject: string
  stages: Array<{ stageIndex: number; name: string; reviewerUserIds: string[]; reviewerGroupIds: string[]; minApprovals: number }>
  grantedTtlSeconds: number
  chatopsKind: 'slack' | 'teams' | null
  enabled: boolean
}
export type StageDraft = { key: string; name: string; users: string[]; groups: string[]; approvals: string }
export type WorkflowDraft = {
  name: string
  subject: string
  hours: string
  stages: StageDraft[]
  chatops: 'none' | 'slack' | 'teams'
  webhook: string
  secret: string
}
export const MAX_STAGES = 5
export const MAX_GRANT_HOURS = 720

/** What an approval line opens. An app that signs people in is gated by its protocol's own subject, not by its card. */
export const appSubject = (app: { slug: string; protocol: string; binding: string | null }) =>
  app.binding && app.protocol !== 'bookmark' ? `${app.protocol}:${app.binding}` : `app:${app.slug}`

const whole = (value: string, min: number, max: number) => {
  const number = Number(value)
  return value.trim() !== '' && Number.isInteger(number) && number >= min && number <= max ? number : null
}

export function prepareWorkflow(draft: WorkflowDraft): Prepared<Record<string, unknown>> {
  if (!draft.name.trim()) return problem('이름을 입력하세요.')
  if (!draft.subject) return problem('승인되면 열어 줄 앱이나 그룹을 고르세요.')
  const hours = whole(draft.hours, 1, MAX_GRANT_HOURS)
  if (hours === null) return problem(`사용 기간은 1시간에서 ${MAX_GRANT_HOURS}시간(30일) 사이로 입력하세요.`)
  const stages: Workflow['stages'] = []
  for (const [stageIndex, stage] of draft.stages.entries()) {
    const label = `${stageIndex + 1}단계`
    if (!stage.name.trim()) return problem(`${label}의 이름을 입력하세요.`)
    if (stage.users.length + stage.groups.length === 0) return problem(`${label}에서 결재할 사람이나 그룹을 고르세요.`)
    const approvals = whole(stage.approvals, 1, 100)
    if (approvals === null) return problem(`${label}의 필요한 승인 수는 1명 이상이어야 해요.`)
    if (!stage.groups.length && approvals > stage.users.length) {
      return problem(`${label}에서 고른 사람은 ${stage.users.length}명인데 ${approvals}명의 승인이 필요해요.`)
    }
    stages.push({ stageIndex, name: stage.name.trim(), reviewerUserIds: stage.users, reviewerGroupIds: stage.groups, minApprovals: approvals })
  }
  if (draft.chatops !== 'none') {
    if (!/^https:\/\/\S+$/.test(draft.webhook.trim())) return problem('웹훅 주소는 https://로 시작해야 해요.')
    if (new TextEncoder().encode(draft.secret.trim()).length < 32) return problem('서명 키는 32바이트 이상이어야 해요.')
  }
  return {
    error: null,
    body: {
      name: draft.name.trim(),
      subject: draft.subject,
      grantedTtlSeconds: hours * 3600,
      stages,
      ...(draft.chatops === 'none' ? {} : { chatopsKind: draft.chatops, chatopsWebhookUrl: draft.webhook.trim(), chatopsSecret: draft.secret.trim() }),
    },
  }
}

// Access reviews (src/iga/certifications.ts)

export type Campaign = {
  id: string
  name: string
  description: string
  scopeType: 'group' | 'application'
  scopeTargetId: string
  reviewerUserId: string
  status: 'active' | 'completed' | 'cancelled'
  dueAt: string
  createdAt: string
  completedAt: string | null
  total: number
  decided: number
}
export type CampaignDraft = {
  name: string
  description: string
  scopeType: Campaign['scopeType']
  scopeTargetId: string
  reviewerUserId: string
  /** A day (yyyy-mm-dd); the review is due at its end, here. */
  dueOn: string
}

export function prepareCampaign(draft: CampaignDraft, now = new Date()): Prepared<Record<string, string>> {
  if (!draft.scopeTargetId) return problem(draft.scopeType === 'group' ? '검토할 그룹을 고르세요.' : '검토할 앱을 고르세요.')
  if (!draft.name.trim()) return problem('이름을 입력하세요.')
  if (!draft.reviewerUserId) return problem('검토할 사람을 고르세요.')
  const due = new Date(`${draft.dueOn}T23:59:59`)
  if (!draft.dueOn || Number.isNaN(due.getTime())) return problem('마감일을 고르세요.')
  if (due <= now) return problem('마감일은 오늘이거나 그 뒤여야 해요.')
  return {
    error: null,
    body: {
      name: draft.name.trim(),
      description: draft.description.trim(),
      scopeType: draft.scopeType,
      scopeTargetId: draft.scopeTargetId,
      reviewerUserId: draft.reviewerUserId,
      dueAt: due.toISOString(),
    },
  }
}

/** Those still going come first, the earliest due on top; then the finished ones, the latest first. */
export function orderCampaigns(campaigns: readonly Campaign[]): Campaign[] {
  const going = campaigns.filter((campaign) => campaign.status === 'active').sort((a, b) => a.dueAt.localeCompare(b.dueAt))
  const done = campaigns
    .filter((campaign) => campaign.status !== 'active')
    .sort((a, b) => (b.completedAt ?? b.createdAt).localeCompare(a.completedAt ?? a.createdAt))
  return [...going, ...done]
}
