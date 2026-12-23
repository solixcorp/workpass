import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Empty, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { formatDateTime } from '@/lib/format'
import { formatDuration } from '@/lib/access-requests'

const workflowsPath = '/api/admin/iga/workflows'
const campaignsPath = '/api/admin/iga/certifications'
const workflowsKey = ['admin', 'iga', 'workflows'] as const
const campaignsKey = ['admin', 'iga', 'campaigns'] as const

type Workflow = {
  id: string
  name: string
  subject: string
  stages: { name: string; minApprovals: number }[]
  grantedTtlSeconds: number
  chatopsKind: 'slack' | 'teams' | null
  enabled: boolean
}

type Campaign = {
  id: string
  name: string
  scopeType: 'group' | 'application'
  scopeTargetId: string
  reviewerUserId: string
  dueAt: string
  status: 'active' | 'completed' | 'cancelled'
  decided: number
  total: number
}

const ids = (value: FormDataEntryValue | null) => String(value ?? '').split(',').map((id) => id.trim()).filter(Boolean)

export function IgaWorkflowsSection() {
  const queryClient = useQueryClient()
  const [creating, setCreating] = useState(false)
  const query = useQuery({ queryKey: workflowsKey, queryFn: () => apiFetch<{ workflows: Workflow[] }>(workflowsPath) })
  const toggle = useMutation({
    mutationFn: (workflow: Workflow) => apiFetch(`${workflowsPath}/${workflow.id}`, {
      method: 'PATCH', body: JSON.stringify({ enabled: !workflow.enabled }),
    }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: workflowsKey }),
    onError: () => toast.error('결재 흐름 상태를 바꾸지 못했어요.'),
  })

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-md font-semibold text-ink">다단계 결재 흐름</h2>
          <p className="text-ink-2">단계별 검토자와 필요한 승인 수를 정해요.</p>
        </div>
        {creating ? null : <Button onClick={() => setCreating(true)}>결재 흐름 추가</Button>}
      </div>
      {creating ? <WorkflowForm onClose={() => setCreating(false)} /> : null}
      {query.isPending ? <Skeleton className="h-20 rounded-lg" /> : query.isError ? (
        <Alert variant="destructive"><AlertDescription>결재 흐름을 불러오지 못했어요.</AlertDescription></Alert>
      ) : query.data.workflows.length === 0 ? (
        <Empty><EmptyHeader><EmptyTitle>등록된 결재 흐름이 없어요.</EmptyTitle></EmptyHeader></Empty>
      ) : (
        <ItemGroup className="gap-2">
          {query.data.workflows.map((workflow) => (
            <Item key={workflow.id} variant="outline">
              <ItemContent>
                <ItemTitle>{workflow.name} <Badge variant="secondary">{workflow.enabled ? '요청 접수 중' : '요청 접수 중지'}</Badge></ItemTitle>
                <ItemDescription>{workflow.subject} · 권한 유지 {formatDuration(workflow.grantedTtlSeconds)}{workflow.chatopsKind ? ` · ${workflow.chatopsKind === 'slack' ? 'Slack' : 'Microsoft Teams'}` : ''}</ItemDescription>
                <ItemDescription>{workflow.stages.map((stage) => `${stage.name} (${stage.minApprovals}명)`).join(' → ')}</ItemDescription>
              </ItemContent>
              <ItemActions><Button variant="outline" size="sm" disabled={toggle.isPending} onClick={() => toggle.mutate(workflow)}>
                {workflow.enabled ? '요청 접수 중지' : '요청 접수 시작'}
              </Button></ItemActions>
            </Item>
          ))}
        </ItemGroup>
      )}
    </section>
  )
}

function WorkflowForm({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const [stages, setStages] = useState(() => [crypto.randomUUID()])
  const [chatops, setChatops] = useState('none')
  const create = useMutation({
    mutationFn: (body: object) => apiFetch(workflowsPath, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: workflowsKey })
      toast.success('결재 흐름을 추가했어요.')
      onClose()
    },
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    create.mutate({
      name: data.get('name'), subject: data.get('subject'), grantedTtlSeconds: Number(data.get('ttl')),
      stages: stages.map((key, stageIndex) => ({
        stageIndex, name: data.get(`${key}-name`), minApprovals: Number(data.get(`${key}-quorum`)),
        reviewerUserIds: ids(data.get(`${key}-users`)), reviewerGroupIds: ids(data.get(`${key}-groups`)),
      })),
      chatopsKind: chatops === 'none' ? null : chatops,
      chatopsWebhookUrl: data.get('webhook'), chatopsSecret: data.get('secret'),
    })
  }

  return (
    <form onSubmit={submit} className="rounded-lg border p-4">
      <FieldGroup>
        <Field><FieldLabel htmlFor="iga-workflow-name">흐름 이름</FieldLabel><Input id="iga-workflow-name" name="name" maxLength={120} required /></Field>
        <Field><FieldLabel htmlFor="iga-subject">대상 식별자</FieldLabel><Input id="iga-subject" name="subject" placeholder="app:wiki" required />
          <FieldDescription>앱은 app:슬러그, 프로토콜 앱은 oidc:클라이언트 ID, 그룹은 group:그룹 ID 형식으로 입력해요.</FieldDescription>
        </Field>
        <Field><FieldLabel htmlFor="iga-ttl">권한 유지 시간 (초)</FieldLabel><Input id="iga-ttl" name="ttl" type="number" min={60} max={2592000} defaultValue={28800} required /></Field>
        {stages.map((key, index) => (
          <FieldSet key={key} className="rounded-lg border p-4">
            <FieldLegend>{index + 1}단계</FieldLegend>
            <Field><FieldLabel htmlFor={`${key}-name`}>단계 이름</FieldLabel><Input id={`${key}-name`} name={`${key}-name`} required maxLength={120} /></Field>
            <Field><FieldLabel htmlFor={`${key}-users`}>검토자 사용자 ID</FieldLabel><Input id={`${key}-users`} name={`${key}-users`} />
              <FieldDescription>여러 ID는 쉼표로 구분해요.</FieldDescription>
            </Field>
            <Field><FieldLabel htmlFor={`${key}-groups`}>검토자 그룹 ID</FieldLabel><Input id={`${key}-groups`} name={`${key}-groups`} /></Field>
            <Field><FieldLabel htmlFor={`${key}-quorum`}>필요한 승인 수</FieldLabel><Input id={`${key}-quorum`} name={`${key}-quorum`} type="number" min={1} max={100} defaultValue={1} required /></Field>
            {stages.length > 1 ? <Button className="self-start" variant="outline" type="button" onClick={() => setStages(stages.filter((stage) => stage !== key))}>단계 삭제</Button> : null}
          </FieldSet>
        ))}
        <Button className="self-start" variant="outline" type="button" disabled={stages.length >= 5} onClick={() => setStages([...stages, crypto.randomUUID()])}>단계 추가</Button>
        <Field>
          <FieldLabel htmlFor="iga-chatops">ChatOps 서비스</FieldLabel>
          <Select value={chatops} onValueChange={setChatops}>
            <SelectTrigger id="iga-chatops"><SelectValue /></SelectTrigger>
            <SelectContent><SelectGroup><SelectItem value="none">사용 안 함</SelectItem><SelectItem value="slack">Slack</SelectItem><SelectItem value="teams">Microsoft Teams</SelectItem></SelectGroup></SelectContent>
          </Select>
        </Field>
        {chatops !== 'none' ? <>
          <Field><FieldLabel htmlFor="iga-webhook">웹훅 URL</FieldLabel><Input id="iga-webhook" name="webhook" type="url" placeholder="https://" required />
            <FieldDescription>채팅에서 승인과 거절을 받으려면 검토자의 WorkPass ID를 확인하고 서명된 콜백을 보내는 연동 서비스가 필요해요.</FieldDescription>
          </Field>
          <Field><FieldLabel htmlFor="iga-secret">웹훅 서명 키</FieldLabel><Input id="iga-secret" name="secret" type="password" autoComplete="new-password" minLength={32} required />
            <FieldDescription>연동 서비스와 공유하는 32바이트 이상의 키를 입력해요.</FieldDescription>
          </Field>
        </> : null}
        {create.isError ? <Alert variant="destructive"><AlertDescription>결재 흐름을 저장하지 못했어요. 이름, 대상, 단계별 검토자 수와 웹훅 설정을 확인해 주세요.</AlertDescription></Alert> : null}
        <div className="flex gap-2"><Button type="submit" disabled={create.isPending}>저장</Button><Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>취소</Button></div>
      </FieldGroup>
    </form>
  )
}

const campaignStatuses = { active: '검토 중', completed: '완료', cancelled: '취소' } as const

export function IgaCampaignsSection() {
  const queryClient = useQueryClient()
  const [creating, setCreating] = useState(false)
  const query = useQuery({ queryKey: campaignsKey, queryFn: () => apiFetch<{ campaigns: Campaign[] }>(campaignsPath) })

  const complete = useMutation({
    mutationFn: (id: string) => apiFetch(`${campaignsPath}/${id}/complete`, { method: 'POST' }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: campaignsKey })
      toast.success('캠페인을 완료했어요.')
    },
    onError: () => toast.error('캠페인을 완료하지 못했어요.'),
  })

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-md font-semibold text-ink">정기 권한 감사 캠페인</h2>
          <p className="text-ink-2">그룹이나 앱에 현재 부여된 권한을 모아 검토를 요청해요.</p>
        </div>
        {creating ? null : <Button onClick={() => setCreating(true)}>캠페인 만들기</Button>}
      </div>
      {creating ? <CampaignForm onClose={() => setCreating(false)} /> : null}
      {query.isPending ? <Skeleton className="h-20 rounded-lg" /> : query.isError ? (
        <Alert variant="destructive"><AlertDescription>캠페인을 불러오지 못했어요.</AlertDescription></Alert>
      ) : query.data.campaigns.length === 0 ? (
        <Empty><EmptyHeader><EmptyTitle>등록된 캠페인이 없어요.</EmptyTitle></EmptyHeader></Empty>
      ) : (
        <ItemGroup className="gap-2">
          {query.data.campaigns.map((campaign) => (
            <Item key={campaign.id} variant="outline">
              <ItemContent>
                <ItemTitle>{campaign.name} <Badge variant="secondary">{campaignStatuses[campaign.status]}</Badge></ItemTitle>
                <ItemDescription>검토 완료 {campaign.decided} / 전체 {campaign.total} · 마감 {formatDateTime(campaign.dueAt)}</ItemDescription>
                <ItemDescription>{campaign.scopeType === 'group' ? '그룹' : '앱'} {campaign.scopeTargetId} · 검토자 {campaign.reviewerUserId}</ItemDescription>
              </ItemContent>
              {campaign.status === 'active' ? <ItemActions>
                <ConfirmAction title="캠페인을 완료할까요?" description="아직 결정하지 않은 항목은 현재 권한을 유지해요." confirmLabel="캠페인 완료" onConfirm={() => complete.mutate(campaign.id)}>
                  <Button variant="outline" size="sm" disabled={complete.isPending}>캠페인 완료</Button>
                </ConfirmAction>
              </ItemActions> : null}
            </Item>
          ))}
        </ItemGroup>
      )}
    </section>
  )
}

function CampaignForm({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const [scopeType, setScopeType] = useState('group')
  const targets = useQuery({
    queryKey: ['admin', 'iga', 'targets', scopeType],
    queryFn: async () => scopeType === 'group'
      ? (await apiFetch<{ groups: { id: string; name: string }[] }>('/api/admin/directory-groups?limit=100')).groups
      : (await apiFetch<{ applications: { id: string; name: string }[] }>('/api/admin/applications')).applications,
  })
  const users = useQuery({
    queryKey: ['admin', 'iga', 'users'],
    queryFn: async () => {
      const { data, error } = await authClient.admin.listUsers({ query: { limit: 100 } })
      if (error) throw error
      return data?.users ?? []
    },
  })
  const create = useMutation({
    mutationFn: (body: object) => apiFetch(campaignsPath, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: campaignsKey })
      toast.success('캠페인을 만들었어요.')
      onClose()
    },
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    create.mutate({
      name: data.get('name'), description: data.get('description'), scopeType, scopeTargetId: data.get('target'),
      reviewerUserId: data.get('reviewer'), dueAt: new Date(String(data.get('dueAt'))).toISOString(),
    })
  }

  return (
    <form onSubmit={submit} className="rounded-lg border p-4">
      <FieldGroup>
        <Field><FieldLabel htmlFor="iga-campaign-name">캠페인 이름</FieldLabel><Input id="iga-campaign-name" name="name" required maxLength={120} /></Field>
        <Field><FieldLabel htmlFor="iga-campaign-description">설명</FieldLabel><Textarea id="iga-campaign-description" name="description" maxLength={2000} /></Field>
        <Field>
          <FieldLabel htmlFor="iga-scope">감사 범위</FieldLabel>
          <Select value={scopeType} onValueChange={setScopeType}>
            <SelectTrigger id="iga-scope"><SelectValue /></SelectTrigger>
            <SelectContent><SelectGroup><SelectItem value="group">그룹</SelectItem><SelectItem value="application">앱</SelectItem></SelectGroup></SelectContent>
          </Select>
        </Field>
        <Field>
          <FieldLabel htmlFor="iga-campaign-target">{scopeType === 'group' ? '그룹 ID' : '앱 ID'}</FieldLabel>
          <Input key={scopeType} id="iga-campaign-target" name="target" list="iga-campaign-targets" required />
          <datalist id="iga-campaign-targets">{targets.data?.map((target) => <option key={target.id} value={target.id}>{target.name}</option>)}</datalist>
        </Field>
        <Field>
          <FieldLabel htmlFor="iga-campaign-reviewer">검토자 사용자 ID</FieldLabel>
          <Input id="iga-campaign-reviewer" name="reviewer" list="iga-campaign-reviewers" required />
          <datalist id="iga-campaign-reviewers">{users.data?.map((user) => <option key={user.id} value={user.id}>{user.name} · {user.email}</option>)}</datalist>
        </Field>
        <Field><FieldLabel htmlFor="iga-campaign-due">검토 마감</FieldLabel><Input id="iga-campaign-due" name="dueAt" type="datetime-local" required /></Field>
        {create.isError ? <Alert variant="destructive"><AlertDescription>캠페인을 만들지 못했어요. 대상, 검토자, 마감일을 확인해 주세요.</AlertDescription></Alert> : null}
        <div className="flex gap-2"><Button type="submit" disabled={create.isPending}>캠페인 만들기</Button><Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>취소</Button></div>
      </FieldGroup>
    </form>
  )
}
