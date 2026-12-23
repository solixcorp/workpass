import type { StepKind, WorkflowStep } from './connection-rules'

export type Workflow = {
  id: string
  name: string
  trigger_event_type: string
  condition_outcome: 'success' | 'failure' | 'denied' | null
  steps: WorkflowStep[]
  enabled: number
  last_run_at: string | null
}

export const OUTCOMES = { success: '성공했을 때', failure: '실패했을 때', denied: '거부됐을 때' } as const
export const STEP_LABELS: Record<StepKind, string> = {
  add_to_group: '그룹에 넣기',
  remove_from_group: '그룹에서 빼기',
  set_user_attribute: '사용자 속성 바꾸기',
  revoke_user_sessions: '모든 기기에서 로그아웃',
  send_webhook: '다른 시스템에 알리기 (웹훅)',
}
