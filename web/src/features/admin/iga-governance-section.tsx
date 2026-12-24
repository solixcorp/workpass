import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Switch } from '@/components/ui/switch'
import { ListState, SectionHeading } from '@/features/integrations/hub-parts'
import { apiFetch } from '@/lib/api'
import { formatDuration, subjectLabel } from '@/lib/access-requests'
import { dueState } from '@/lib/certifications'
import { formatDateTime, formatDay } from '@/lib/format'
import { orderCampaigns, refusalText, type Campaign, type Workflow } from '@/lib/governance'
import { CampaignDialog } from './iga-campaign-dialog'
import { WorkflowDialog } from './iga-workflow-dialog'
import { appRowsQuery, namesOf, useGroupNames, usePeople, useSubjectNames } from './governance-data'

const workflowsPath = '/api/admin/iga/workflows'
const campaignsPath = '/api/admin/iga/certifications'
const workflowsKey = ['admin', 'iga', 'workflows'] as const
const campaignsKey = ['admin', 'iga', 'campaigns'] as const

/** Approval lines: requests that several people approve one after another. */
export function IgaWorkflowsSection() {
  const queryClient = useQueryClient()
  const [creating, setCreating] = useState(false)
  const query = useQuery({
    queryKey: workflowsKey,
    queryFn: async () => (await apiFetch<{ workflows: Workflow[] }>(workflowsPath)).workflows,
  })
  const nameOf = useSubjectNames()
  const groups = useGroupNames()
  const person = usePeople((query.data ?? []).flatMap((workflow) => workflow.stages.flatMap((stage) => stage.reviewerUserIds)))

  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiFetch(`${workflowsPath}/${id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
    onSuccess: (_result, { enabled }) => toast.success(enabled ? '이제 새 요청을 받아요.' : '새 요청을 받지 않아요. 이미 들어온 요청은 계속 결재할 수 있어요.'),
    onError: (cause: unknown) => toast.error(refusalText(cause, '상태를 바꾸지 못했어요.')),
    onSettled: () => queryClient.invalidateQueries({ queryKey: workflowsKey }),
  })

  const add = (
    <Button variant="outline" size="sm" onClick={() => setCreating(true)}>
      <PlusIcon data-icon="inline-start" />
      결재선 추가
    </Button>
  )

  return (
    <section className="flex flex-col gap-3">
      <SectionHeading
        title="결재선"
        description="여러 사람이 순서대로 승인해야 열리는 앱이나 그룹에 써요. 들어온 요청은 그 단계에서 결재할 사람의 접근 요청 화면에 나타나요."
        action={query.data?.length ? add : undefined}
      />
      <ListState
        query={query}
        failed="결재선을 불러오지 못했어요."
        empty={query.data?.length === 0}
        emptyTitle="결재선이 없어요"
        emptyDescription="팀장이 승인한 뒤 보안 담당자가 한 번 더 승인하는 것처럼, 단계마다 결재할 사람을 정할 수 있어요."
        emptyAction={add}
      >
        <ItemGroup className="gap-2">
          {query.data?.map((workflow) => (
            <Item key={workflow.id} variant="outline" className="items-start">
              <ItemContent className="min-w-0 basis-60">
                <ItemTitle>
                  {workflow.name}
                  {workflow.enabled ? null : <Badge variant="outline">요청 안 받음</Badge>}
                </ItemTitle>
                <ItemDescription>
                  {nameOf(workflow.subject) ?? subjectLabel(workflow.subject, null)} · 승인되면 {formatDuration(workflow.grantedTtlSeconds)} 동안 사용
                  {workflow.chatopsKind ? ` · ${workflow.chatopsKind === 'slack' ? 'Slack' : 'Microsoft Teams'}로 알림` : ''}
                </ItemDescription>
                <ol className="mt-1.5 flex flex-col gap-1 text-[13px]">
                  {workflow.stages.map((stage) => (
                    <li key={stage.stageIndex} className="flex flex-wrap gap-x-2">
                      <span className="font-medium text-ink">
                        {stage.stageIndex + 1}. {stage.name}
                      </span>
                      <span className="min-w-0 text-ink-2">
                        {namesOf([...stage.reviewerUserIds.map((id) => person(id).name), ...stage.reviewerGroupIds.map((id) => `${groups.get(id) ?? '삭제된'} 그룹`)])}
                        {stage.reviewerUserIds.length === 1 && !stage.reviewerGroupIds.length ? ' 승인' : ` 중 ${stage.minApprovals}명 승인`}
                      </span>
                    </li>
                  ))}
                </ol>
              </ItemContent>
              <ItemActions>
                <Switch
                  aria-label={`${workflow.name} 요청 받기`}
                  checked={workflow.enabled}
                  disabled={toggle.isPending}
                  onCheckedChange={(enabled) => toggle.mutate({ id: workflow.id, enabled })}
                />
              </ItemActions>
            </Item>
          ))}
        </ItemGroup>
      </ListState>
      <WorkflowDialog open={creating} existing={query.data ?? []} onClose={() => setCreating(false)} />
    </section>
  )
}

/** Access reviews: who has what right now, and a reviewer who keeps or takes back each of them. */
export function IgaCampaignsSection() {
  const queryClient = useQueryClient()
  const [creating, setCreating] = useState(false)
  const query = useQuery({
    queryKey: campaignsKey,
    queryFn: async () => (await apiFetch<{ campaigns: Campaign[] }>(campaignsPath)).campaigns,
  })
  const apps = useQuery(appRowsQuery)
  const groups = useGroupNames()
  const person = usePeople((query.data ?? []).map((campaign) => campaign.reviewerUserId))

  const complete = useMutation({
    mutationFn: (id: string) => apiFetch(`${campaignsPath}/${id}/complete`, { method: 'POST', body: '{}' }),
    onSuccess: () => toast.success('검토를 끝냈어요.'),
    onError: (cause: unknown) => toast.error(refusalText(cause, '검토를 끝내지 못했어요.')),
    onSettled: () =>
      Promise.all([queryClient.invalidateQueries({ queryKey: campaignsKey }), queryClient.invalidateQueries({ queryKey: ['iga', 'review-inbox'] })]),
  })

  const scope = (campaign: Campaign) =>
    campaign.scopeType === 'group'
      ? `${groups.get(campaign.scopeTargetId) ?? '삭제된'} 그룹`
      : (apps.data?.find((app) => app.id === campaign.scopeTargetId)?.name ?? '삭제된 앱')
  const add = (
    <Button variant="outline" size="sm" onClick={() => setCreating(true)}>
      <PlusIcon data-icon="inline-start" />
      검토 시작
    </Button>
  )

  return (
    <section className="flex flex-col gap-3">
      <SectionHeading
        title="권한 검토"
        description="그룹이나 앱의 권한을 지금 누가 갖고 있는지 모아 검토자에게 보내요. 검토자는 한 명씩 유지할지 회수할지 정해요."
        action={query.data?.length ? add : undefined}
      />
      <ListState
        query={query}
        failed="권한 검토를 불러오지 못했어요."
        empty={query.data?.length === 0}
        emptyTitle="시작한 권한 검토가 없어요"
        emptyDescription="분기마다 한 번처럼 때가 되면 검토를 시작해, 더는 필요 없는 권한을 회수하세요."
        emptyAction={add}
      >
        <ItemGroup className="gap-2">
          {orderCampaigns(query.data ?? []).map((campaign) => {
            const active = campaign.status === 'active'
            const due = dueState(campaign.dueAt)
            const left = campaign.total - campaign.decided
            return (
              <Item key={campaign.id} variant="outline">
                <ItemContent className="min-w-0 basis-60">
                  <ItemTitle>
                    {campaign.name}
                    <Badge variant={active ? 'info' : 'secondary'}>{active ? '진행 중' : campaign.status === 'completed' ? '끝남' : '취소됨'}</Badge>
                  </ItemTitle>
                  <ItemDescription>
                    {scope(campaign)} · 검토자 {person(campaign.reviewerUserId).name}
                  </ItemDescription>
                  <ItemDescription className="tabular-nums">
                    {campaign.total === 0 ? '검토할 권한이 없었어요' : `${campaign.total}건 중 ${campaign.decided}건 확인`}
                    {active ? (
                      <>
                        <span title={formatDateTime(campaign.dueAt)}>{` · ${formatDay(campaign.dueAt)}까지 · `}</span>
                        <span className={due.tone === 'late' ? 'font-medium text-danger-text' : due.tone === 'soon' ? 'font-medium text-warn-text' : undefined}>{due.text}</span>
                      </>
                    ) : campaign.completedAt ? (
                      <span title={formatDateTime(campaign.completedAt)}>{` · ${formatDay(campaign.completedAt)}에 끝남`}</span>
                    ) : null}
                  </ItemDescription>
                </ItemContent>
                {active ? (
                  <ItemActions>
                    <ConfirmAction
                      title="이 검토를 끝낼까요?"
                      description={
                        left > 0
                          ? `아직 정하지 않은 ${left}건은 지금 권한을 그대로 유지해요. 끝낸 검토는 다시 열 수 없어요.`
                          : '끝낸 검토는 다시 열 수 없어요.'
                      }
                      details={[
                        { label: '검토', value: campaign.name },
                        { label: '확인', value: `${campaign.total}건 중 ${campaign.decided}건` },
                      ]}
                      confirmLabel="검토 끝내기"
                      onConfirm={() => complete.mutate(campaign.id)}
                    >
                      <Button variant="outline" size="sm" disabled={complete.isPending}>
                        끝내기
                      </Button>
                    </ConfirmAction>
                  </ItemActions>
                ) : null}
              </Item>
            )
          })}
        </ItemGroup>
      </ListState>
      <CampaignDialog open={creating} onClose={() => setCreating(false)} />
    </section>
  )
}
