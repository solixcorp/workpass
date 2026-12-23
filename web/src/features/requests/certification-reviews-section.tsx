import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

type CertificationItem = {
  id: string
  campaignId: string
  campaignName: string
  description: string
  dueAt: string
  userEmail: string
  userName: string
  entitlementKind: 'group_member' | 'temporal_grant'
  entitlementRef: string
}

type CertificationDecision = 'certified' | 'revoked'

const certificationKey = ['iga', 'certification-reviews'] as const
const certificationPath = '/api/iga/certifications'

export function CertificationReviewsSection() {
  const queryClient = useQueryClient()
  const [target, setTarget] = useState<{ item: CertificationItem; decision: CertificationDecision } | null>(null)
  const query = useQuery({ queryKey: certificationKey, queryFn: () => apiFetch<{ items: CertificationItem[] }>(certificationPath) })
  const review = useMutation({
    mutationFn: ({ item, decision, note }: { item: CertificationItem; decision: CertificationDecision; note: string }) =>
      apiFetch(`${certificationPath}/${item.campaignId}/items/${item.id}/decide`, { method: 'POST', body: JSON.stringify({ decision, note }) }),
    onSuccess: async (_result, { decision }) => {
      await queryClient.invalidateQueries({ queryKey: certificationKey })
      toast.success(decision === 'certified' ? '권한 유지를 승인했어요.' : '권한을 회수했어요.')
      setTarget(null)
    },
  })

  if (query.data?.items.length === 0) return null

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold text-ink">내가 검토할 권한 감사</h2>
      {query.isPending ? <Skeleton className="h-20 rounded-lg" /> : query.isError ? (
        <Alert variant="destructive"><AlertDescription>권한 감사 항목을 불러오지 못했어요.</AlertDescription></Alert>
      ) : (
        <ItemGroup className="gap-2">
          {query.data.items.map((item) => (
            <Item key={item.id} variant="outline">
              <ItemContent>
                <ItemTitle>{item.userName} <Badge variant="secondary">{item.entitlementKind === 'group_member' ? '그룹 멤버' : '임시 권한'}</Badge></ItemTitle>
                <ItemDescription>{item.userEmail} · {item.campaignName} · 마감 {formatDateTime(item.dueAt)}</ItemDescription>
                <ItemDescription>{item.entitlementRef}</ItemDescription>
                {item.description ? <ItemDescription>{item.description}</ItemDescription> : null}
              </ItemContent>
              <ItemActions className="flex-wrap">
                <Button variant="outline" size="sm" onClick={() => { review.reset(); setTarget({ item, decision: 'revoked' }) }}>권한 회수</Button>
                <Button size="sm" onClick={() => { review.reset(); setTarget({ item, decision: 'certified' }) }}>유지 승인</Button>
              </ItemActions>
            </Item>
          ))}
        </ItemGroup>
      )}
      <Dialog open={target !== null} onOpenChange={(open) => { if (!open && !review.isPending) setTarget(null) }}>
        {target ? (
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{target.decision === 'certified' ? '권한 유지를 승인할까요?' : '권한을 회수할까요?'}</DialogTitle>
              <DialogDescription>{target.decision === 'certified'
                ? `${target.item.userName} 님의 권한을 유지해요.`
                : `${target.item.userName} 님의 ${target.item.entitlementKind === 'group_member' ? '그룹 멤버십' : '임시 권한'}을 즉시 회수해요.`}</DialogDescription>
            </DialogHeader>
            <form className="flex flex-col gap-4" onSubmit={(event) => {
              event.preventDefault()
              review.mutate({ ...target, note: String(new FormData(event.currentTarget).get('note') ?? '') })
            }}>
              <FieldGroup><Field><FieldLabel htmlFor="certification-note">검토 메모 (선택)</FieldLabel><Textarea id="certification-note" name="note" maxLength={2000} /></Field></FieldGroup>
              {review.isError ? <Alert variant="destructive"><AlertDescription>검토 결과를 저장하지 못했어요. 항목이 아직 검토 중인지 확인해 주세요.</AlertDescription></Alert> : null}
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setTarget(null)} disabled={review.isPending}>취소</Button>
                <Button type="submit" variant={target.decision === 'revoked' ? 'destructive' : 'default'} disabled={review.isPending}>
                  {target.decision === 'certified' ? '유지 승인' : '권한 회수'}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        ) : null}
      </Dialog>
    </section>
  )
}

const stagedKey = ['iga', 'staged-requests'] as const
const stagedPath = '/api/iga/staged-requests'
const stagedStatus = { pending: '검토 중', approved: '승인', denied: '거절', cancelled: '취소', expired: '만료', revoked: '회수' } as const
type StagedRequest = {
  id: string
  subject: string
  currentStage: number
  status: keyof typeof stagedStatus
  justification: string
  grantedExpiresAt: string | null
}
type StagedQueue = {
  mine: StagedRequest[]
  reviews: (StagedRequest & { stageName: string })[]
  options: { subject: string; name: string }[]
}

export function StagedRequestsSection() {
  const queryClient = useQueryClient()
  const [subject, setSubject] = useState('')
  const [justification, setJustification] = useState('')
  const query = useQuery({ queryKey: stagedKey, queryFn: () => apiFetch<StagedQueue>(stagedPath) })
  const create = useMutation({
    mutationFn: () => apiFetch(stagedPath, { method: 'POST', body: JSON.stringify({ subject, justification }) }),
    onSuccess: async () => {
      setSubject('')
      setJustification('')
      await queryClient.invalidateQueries({ queryKey: stagedKey })
      toast.success('접근을 요청했어요.')
    },
    onError: () => toast.error('접근을 요청하지 못했어요. 같은 대상에 검토 중인 요청이 있는지 확인해 주세요.'),
  })
  const review = useMutation({
    mutationFn: ({ request, decision }: { request: StagedRequest; decision: 'approve' | 'deny' }) =>
      apiFetch(`${stagedPath}/${request.id}/decide`, { method: 'POST', body: JSON.stringify({ stageIndex: request.currentStage, decision }) }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: stagedKey })
      toast.success('결재 결과를 저장했어요.')
    },
    onError: async () => {
      await queryClient.invalidateQueries({ queryKey: stagedKey })
      toast.error('결재 결과를 저장하지 못했어요.')
    },
  })
  const data = query.data
  if (data && data.mine.length + data.reviews.length + data.options.length === 0) return null

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (subject && justification.trim()) create.mutate()
  }

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold text-ink">다단계 접근 요청</h2>
      {query.isPending ? <Skeleton className="h-20 rounded-lg" /> : query.isError ? (
        <Alert variant="destructive"><AlertDescription>다단계 요청을 불러오지 못했어요.</AlertDescription></Alert>
      ) : data ? <>
        {data.reviews.length > 0 ? <ItemGroup className="gap-2">
          {data.reviews.map((request) => <Item key={request.id} variant="outline">
            <ItemContent>
              <ItemTitle>{request.subject} <Badge variant="secondary">{request.currentStage + 1}단계 · {request.stageName}</Badge></ItemTitle>
              <ItemDescription>{request.justification}</ItemDescription>
            </ItemContent>
            <ItemActions>
              <Button variant="outline" size="sm" disabled={review.isPending} onClick={() => review.mutate({ request, decision: 'deny' })}>거절</Button>
              <Button size="sm" disabled={review.isPending} onClick={() => review.mutate({ request, decision: 'approve' })}>승인</Button>
            </ItemActions>
          </Item>)}
        </ItemGroup> : null}
        {data.options.length > 0 ? <form onSubmit={submit} className="rounded-lg border p-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="staged-subject">접근할 대상</FieldLabel>
              <Select value={subject} onValueChange={setSubject}>
                <SelectTrigger id="staged-subject"><SelectValue placeholder="대상을 선택해 주세요" /></SelectTrigger>
                <SelectContent><SelectGroup>{data.options.map((option) => <SelectItem key={option.subject} value={option.subject}>{option.name}</SelectItem>)}</SelectGroup></SelectContent>
              </Select>
            </Field>
            <Field><FieldLabel htmlFor="staged-justification">요청 사유</FieldLabel><Textarea id="staged-justification" value={justification} onChange={(event) => setJustification(event.target.value)} maxLength={2000} required /></Field>
            <Button type="submit" className="self-start" disabled={create.isPending || !subject || !justification.trim()}>접근 요청</Button>
          </FieldGroup>
        </form> : null}
        {data.mine.length > 0 ? <ItemGroup className="gap-2">
          {data.mine.map((request) => <Item key={request.id} variant="outline">
            <ItemContent>
              <ItemTitle>{request.subject} <Badge variant="secondary">{stagedStatus[request.status]}</Badge></ItemTitle>
              <ItemDescription>{request.justification}</ItemDescription>
              {request.status === 'pending' ? <ItemDescription>{request.currentStage + 1}단계에서 검토 중이에요.</ItemDescription> : null}
              {request.status === 'approved' ? <ItemDescription>만료 {formatDateTime(request.grantedExpiresAt)}</ItemDescription> : null}
            </ItemContent>
          </Item>)}
        </ItemGroup> : null}
      </> : null}
    </section>
  )
}
