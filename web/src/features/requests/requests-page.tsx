import { cn } from 'cn'
import { ConfirmAction } from '@/components/confirm-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckIcon, XIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import {
  formatDuration,
  subjectLabel,
  type AccessRequest,
  type Requestable,
} from '@/lib/access-requests'
import { formatDateTime } from '@/lib/format'
import { RequestAppDialog } from '@/features/me/request-app-dialog'
import { requestState, stagedState } from './request-state'
import { PickItem, PickSpacer, usePrunePicks, useSelectAllOf } from '@/components/pick'
import { RequestsBulkBar } from './requests-bulk-bar'
import { usePeople } from '@/features/admin/governance-data'
import { reviewInboxQuery, stagedLabel, type StagedRequest } from '@/lib/certifications'
import { CertificationReviewsSection } from './certification-reviews-section'
import { mergeReviews, sendReview, type Review, type ReviewDecision } from './reviews'
import { TOUCH } from '@/features/portal/touch'

const requestableKey = ['access', 'requestable'] as const
const mineKey = ['access', 'mine'] as const
const reviewsKey = ['access', 'reviews'] as const

function refreshAll(queryClient: ReturnType<typeof useQueryClient>) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: requestableKey }),
    queryClient.invalidateQueries({ queryKey: mineKey }),
    queryClient.invalidateQueries({ queryKey: reviewsKey }),
    queryClient.invalidateQueries({ queryKey: reviewInboxQuery.queryKey }),
    queryClient.invalidateQueries({ queryKey: ['applications'] }),
  ])
}

export function RequestsPage() {
  const queryClient = useQueryClient()
  const simple = useReviews()
  const inbox = useQuery(reviewInboxQuery)
  const mine = useMine()
  const reviews = mergeReviews(simple.data ?? [], inbox.data?.staged)
  const requester = usePeople(reviews.map((review) => review.requesterId))

  // Pickable lists, each on its own: the requests to review, the access to look over, and my own requests still waiting (the ones I can cancel).
  const waiting = (mine.data ?? []).filter((request) => request.status === 'pending')
  const own = [reviews.map((review) => review.id), waiting.map((request) => request.id)]
  useSelectAllOf([own[0]!, (inbox.data?.items ?? []).map((item) => item.id), own[1]!])
  usePrunePicks(!simple.isPending && !inbox.isPending && !mine.isPending ? own.flat() : undefined)

  return (
    <div className={cn('mx-auto flex w-full max-w-3xl flex-col gap-8', TOUCH)}>
      <PageHeader title="접근 요청" description="필요한 앱을 사유와 함께 요청해요." />
      <ReviewSection reviews={reviews} requesterName={(id) => requester(id).name} failed={simple.isError || inbox.isError} />
      <CertificationReviewsSection />
      <RequestableSection />
      <MineSection />
      <RequestsBulkBar reviews={reviews} mine={waiting} requesterName={(id) => requester(id).name} onDone={() => refreshAll(queryClient)} />
    </div>
  )
}

function useReviews() {
  return useQuery({
    queryKey: reviewsKey,
    queryFn: async () => (await apiFetch<{ pending: AccessRequest[] }>('/api/access-requests/reviews')).pending,
  })
}

function useMine() {
  return useQuery({
    queryKey: mineKey,
    queryFn: async () => (await apiFetch<{ requests: AccessRequest[] }>('/api/access-requests/me')).requests,
  })
}

function SectionError({ children }: { children: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  )
}

function ReviewSection({ reviews, requesterName, failed }: { reviews: Review[]; requesterName: (id: string) => string; failed: boolean }) {
  const queryClient = useQueryClient()
  const [target, setTarget] = useState<{ review: Review; decision: ReviewDecision } | null>(null)
  const [open, setOpen] = useState(false)
  const ask = (review: Review, decision: ReviewDecision) => {
    setTarget({ review, decision })
    setOpen(true)
  }

  // The section stays out of the way for people who review nothing.
  if (!failed && reviews.length === 0 && !open) return null

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">내가 검토할 요청</h2>
      {failed ? <SectionError>검토할 항목 일부를 불러오지 못했어요. 잠시 뒤에 화면을 새로 고쳐 주세요.</SectionError> : null}
      <ItemGroup className="gap-2" data-pick-scope="reviews">
        {reviews.map((review) => (
          <PickItem key={review.id} id={review.id} label={`${requesterName(review.requesterId)}, ${review.title} 요청`} variant="outline">
            <ItemContent className="min-w-0 basis-52">
              <ItemTitle>
                {review.title}
                {review.stageIndex === null ? null : <Badge variant="outline">{review.detail}</Badge>}
              </ItemTitle>
              <ItemDescription className="wrap-anywhere">
                <span className="font-medium text-ink">{requesterName(review.requesterId)}</span> · {review.justification}
              </ItemDescription>
              <ItemDescription className="tabular-nums">
                {formatDateTime(review.createdAt)}
                {review.stageIndex === null ? ` · ${review.detail}` : ''}
              </ItemDescription>
            </ItemContent>
            <ItemActions>
              <Button variant="outline" size="sm" onClick={() => ask(review, 'denied')}>
                <XIcon data-icon="inline-start" />
                거절
              </Button>
              <Button size="sm" onClick={() => ask(review, 'approved')}>
                <CheckIcon data-icon="inline-start" />
                승인
              </Button>
            </ItemActions>
          </PickItem>
        ))}
      </ItemGroup>
      <Dialog open={open} onOpenChange={(next) => !next && setOpen(false)}>
        {target ? (
          <ReviewDialog
            key={`${target.review.id}:${target.decision}`}
            {...target}
            requester={requesterName(target.review.requesterId)}
            onClose={() => setOpen(false)}
            onDone={() => refreshAll(queryClient)}
          />
        ) : null}
      </Dialog>
    </section>
  )
}

function ReviewDialog({
  review: request,
  decision,
  requester,
  onClose,
  onDone,
}: {
  review: Review
  decision: ReviewDecision
  requester: string
  onClose: () => void
  onDone: () => Promise<unknown>
}) {
  const [note, setNote] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const approving = decision === 'approved'

  const review = useMutation({
    mutationFn: () => sendReview(request, decision, note),
    onSuccess: async (settled) => {
      toast.success(!approving ? '요청을 거절했어요.' : settled ? '요청을 승인했어요.' : '승인을 기록했어요. 다른 사람의 승인을 기다려요.')
      onClose()
      await onDone()
    },
    onError: (cause: unknown) =>
      setFailure(
        cause instanceof ApiError && (cause.status === 403 || cause.status === 404)
          ? '이미 검토했거나 처리가 끝난 요청이에요. 화면을 새로 고쳐 확인해 주세요.'
          : '처리하지 못했어요. 잠시 뒤에 다시 시도하세요.',
      ),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    review.mutate()
  }

  return (
    <DialogContent className="sm:max-w-md" onInteractOutside={(event) => review.isPending && event.preventDefault()}>
      <DialogHeader>
        <DialogTitle>
          {request.title} 요청 {approving ? '승인' : '거절'}
        </DialogTitle>
        <DialogDescription>
          {!approving
            ? '거절하면 요청이 바로 닫혀요.'
            : request.stageIndex === null
              ? '승인하면 요청한 기간 동안 사용자가 앱을 열 수 있어요. 승인이 더 필요하면 내 승인만 기록돼요.'
              : '이 단계를 승인해요. 남은 단계가 있으면 다음 사람에게 넘어가고, 마지막 단계면 접근이 열려요.'}
        </DialogDescription>
      </DialogHeader>
      <dl className="grid grid-cols-[5rem_1fr] gap-x-3 gap-y-1.5 rounded-md border bg-tint px-3.5 py-3 text-[13px]">
        <dt className="text-ink-3">요청한 사람</dt>
        <dd>{requester}</dd>
        <dt className="text-ink-3">{request.stageIndex === null ? '기간' : '단계'}</dt>
        <dd>{request.detail}</dd>
        <dt className="text-ink-3">사유</dt>
        <dd className="max-h-40 overflow-y-auto wrap-anywhere whitespace-pre-line">{request.justification}</dd>
      </dl>
      <form id="review" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field data-invalid={failure ? true : undefined}>
            <FieldLabel htmlFor="review-note">메모 (선택)</FieldLabel>
            <Textarea id="review-note" rows={3} maxLength={500} value={note} onChange={(event) => setNote(event.target.value)} />
            {request.stageIndex === null ? <FieldDescription>요청한 사람도 볼 수 있어요.</FieldDescription> : null}
            {failure ? <FieldError>{failure}</FieldError> : null}
          </Field>
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={review.isPending}>
          취소
        </Button>
        <Button type="submit" form="review" variant={approving ? 'default' : 'destructive'} disabled={review.isPending}>
          {review.isPending ? <Spinner data-icon="inline-start" /> : null}
          {approving ? '승인' : '거절'}
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}

function RequestableSection() {
  const { data, isPending, error } = useQuery({
    queryKey: requestableKey,
    queryFn: async () => (await apiFetch<{ requestable: Requestable[] }>('/api/access-requests/requestable')).requestable,
  })
  const mine = useMine()
  const inbox = useQuery(reviewInboxQuery)
  const [target, setTarget] = useState<Wanted | null>(null)
  const [asking, setAsking] = useState(false)
  const [term, setTerm] = useState('')

  const pending = new Set([
    ...(mine.data ?? []).filter((request) => request.status === 'pending').map((request) => request.subject),
    ...(inbox.data?.staged.mine ?? []).filter((request) => request.status === 'pending').map((request) => `staged ${request.subject}`),
  ])
  const wanted: Wanted[] = [
    ...(data ?? []).map((item) => ({ key: item.subject, subject: item.subject, title: subjectLabel(item.subject, item.displayName), maxSeconds: item.maxGrantedExpirySeconds })),
    ...(inbox.data?.staged.options ?? []).map((option) => ({ key: `staged ${option.subject}`, subject: option.subject, title: option.name, maxSeconds: null })),
  ]

  const found = wanted.filter((item) => item.title.toLowerCase().includes(term.trim().toLowerCase()))

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">요청할 수 있는 앱</h2>
      {error ? (
        <SectionError>요청할 수 있는 앱을 불러오지 못했어요.</SectionError>
      ) : isPending || inbox.isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : (
        <>
          {wanted.length > SEARCH_FROM ? (
            <Input type="search" aria-label="앱 찾기" placeholder="앱 이름으로 찾기" className="max-w-sm" value={term} onChange={(event) => setTerm(event.target.value)} />
          ) : null}
          {found.length === 0 && wanted.length > 0 ? <p className="text-[13px] text-ink-2">찾는 앱이 없어요.</p> : null}
          {found.length ? (
            <ItemGroup className="gap-2">
              {found.map((item) => (
                <Item key={item.key} variant="outline">
                  <ItemContent className="min-w-0">
                    <ItemTitle>{item.title}</ItemTitle>
                    <ItemDescription>{item.maxSeconds === null ? '여러 사람의 승인이 필요해요.' : `최대 ${formatDuration(item.maxSeconds)}`}</ItemDescription>
                  </ItemContent>
                  <ItemActions>
                    {pending.has(item.key) ? (
                      <Badge variant="info">검토 중</Badge>
                    ) : (
                      <Button variant="outline" size="sm" aria-label={`${item.title} 접근 요청`} onClick={() => setTarget(item)}>
                        요청
                      </Button>
                    )}
                  </ItemActions>
                </Item>
              ))}
            </ItemGroup>
          ) : null}
          {/* Whatever is not on the list can still be asked of the administrators. */}
          <div className={wanted.length ? 'flex flex-wrap items-center gap-x-2 gap-y-1' : 'flex flex-wrap items-center justify-between gap-x-4 gap-y-3 rounded-lg border px-4 py-3'}>
            <p className="text-[13px] text-ink-2">{wanted.length ? '찾는 앱이 목록에 없나요?' : '지금 바로 요청할 수 있는 앱은 없어요.'}</p>
            <Button variant={wanted.length ? 'ghost' : 'outline'} size="sm" onClick={() => setAsking(true)}>
              관리자에게 말하기
            </Button>
          </div>
        </>
      )}
      <CreateDialog target={target} onClose={() => setTarget(null)} />
      <RequestAppDialog open={asking} onOpenChange={setAsking} />
    </section>
  )
}

const HOUR = 3600
/** A search box is worth its room only for a long list. */
const SEARCH_FROM = 8

/** Something to ask for. With an approval line the period is fixed by the line, so there is no longest one to choose from. */
type Wanted = { key: string; subject: string; title: string; maxSeconds: number | null }

function CreateDialog({ target, onClose }: { target: Wanted | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [justification, setJustification] = useState('')
  const [hours, setHours] = useState('')
  const [failure, setFailure] = useState<string | null>(null)

  const staged = target?.maxSeconds === null
  const max = Math.floor((target?.maxSeconds ?? 0) / HOUR)

  const create = useMutation({
    mutationFn: () =>
      apiFetch(staged ? '/api/iga/staged-requests' : '/api/access-requests', {
        method: 'POST',
        body: JSON.stringify({
          subject: target!.subject,
          justification: justification.trim(),
          ...(hours && !staged ? { requestedExpirySeconds: Number(hours) * HOUR } : {}),
        }),
      }),
    onSuccess: async () => {
      toast.success('접근을 요청했어요.')
      setJustification('')
      setHours('')
      setFailure(null)
      onClose()
      await refreshAll(queryClient)
    },
    onError: () => setFailure('요청하지 못했어요. 이미 검토 중인 요청이 있는지 확인해 주세요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (hours && !staged && (!Number.isInteger(Number(hours)) || Number(hours) < 1 || Number(hours) > max)) {
      setFailure(`기간은 1시간에서 ${max}시간 사이로 입력하세요.`)
      return
    }
    create.mutate()
  }

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && !create.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{target?.title} 접근 요청</DialogTitle>
          <DialogDescription>
            {staged ? '결재할 사람이 차례로 사유를 보고 모두 승인하면, 정해진 기간 동안만 열려요.' : '검토자가 사유를 보고 승인하면, 정해진 기간 동안만 앱을 열 수 있어요.'}
          </DialogDescription>
        </DialogHeader>
        <form id="create-request" onSubmit={submit} noValidate>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="request-justification">요청 사유</FieldLabel>
              <Textarea
                id="request-justification"
                rows={4}
                maxLength={2000}
                value={justification}
                onChange={(event) => setJustification(event.target.value)}
              />
            </Field>
            {staged ? null : (
              <Field>
                <FieldLabel htmlFor="request-hours">필요한 기간</FieldLabel>
                <div className="flex items-center gap-2">
                  <Input
                    id="request-hours"
                    type="number"
                    inputMode="numeric"
                    className="w-28"
                    min={1}
                    max={max}
                    placeholder={String(max)}
                    value={hours}
                    onChange={(event) => setHours(event.target.value)}
                  />
                  <span className="text-sm text-ink-2">시간</span>
                </div>
                <FieldDescription>비워 두면 최대 {max}시간으로 요청해요.</FieldDescription>
              </Field>
            )}
            {failure ? <FieldError>{failure}</FieldError> : null}
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>
            취소
          </Button>
          <Button type="submit" form="create-request" disabled={create.isPending || !justification.trim()}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            요청
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

type MineRow = { id: string; createdAt: string } & ({ simple: AccessRequest } | { staged: StagedRequest })

function MineSection() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useMine()
  const inbox = useQuery(reviewInboxQuery)
  const anyWaiting = (data ?? []).some((request) => request.status === 'pending')
  const rows: MineRow[] = [
    ...(data ?? []).map((simple) => ({ id: simple.id, createdAt: simple.createdAt, simple })),
    ...(inbox.data?.staged.mine ?? []).map((staged) => ({ id: staged.id, createdAt: staged.createdAt, staged })),
  ].sort((a, b) => b.createdAt.localeCompare(a.createdAt))

  const cancel = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/access-requests/${id}/cancel`, { method: 'POST', body: '{}' }),
    onSuccess: async () => {
      toast.success('요청을 취소했어요.')
      await refreshAll(queryClient)
    },
    onError: () => toast.error('취소하지 못했어요.'),
  })

  if (!error && !isPending && !inbox.isPending && rows.length === 0) return null

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">내 요청</h2>
      {error ? (
        <SectionError>내 요청을 불러오지 못했어요.</SectionError>
      ) : isPending || inbox.isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : (
        <ItemGroup className="gap-2" data-pick-scope="mine">
          {rows.map((row) => {
            if ('staged' in row) {
              return (
                <Item key={row.id} variant="outline">
                  {anyWaiting ? <PickSpacer /> : null}
                  <StagedContent request={row.staged} title={stagedLabel(row.staged, inbox.data?.staged.options ?? [])} />
                </Item>
              )
            }
            const request = row.simple
            const state = requestState(request)
            const body = (
              <>
                <ItemContent>
                  <ItemTitle>
                    {subjectLabel(request.subject, request.displayName)}
                    <Badge variant={state.tone}>{state.label}</Badge>
                  </ItemTitle>
                  <ItemDescription>{state.line}</ItemDescription>
                  <ItemDescription className="wrap-anywhere">
                    내 사유: {request.justification}
                    {request.decisionNote ? ` · 검토자 메모: ${request.decisionNote}` : ''}
                  </ItemDescription>
                </ItemContent>
                {request.status === 'pending' ? (
                  <ItemActions>
                    <ConfirmAction
                      title="이 접근 요청을 취소할까요?"
                      description="취소하면 검토가 중단돼요. 다시 필요하면 새로 요청해야 해요."
                      details={[{ label: '앱', value: subjectLabel(request.subject, request.displayName) }]}
                      confirmLabel="요청 취소"
                      onConfirm={() => cancel.mutate(request.id)}
                    >
                      <Button variant="destructive-ghost" size="sm" disabled={cancel.isPending}>
                        취소
                      </Button>
                    </ConfirmAction>
                  </ItemActions>
                ) : null}
              </>
            )
            // Only a request still waiting can be cancelled, so only those cards are picked.
            return request.status === 'pending' ? (
              <PickItem key={request.id} id={request.id} label={`${subjectLabel(request.subject, request.displayName)} 요청`} variant="outline">
                {body}
              </PickItem>
            ) : (
              <Item key={request.id} variant="outline">
                {anyWaiting ? <PickSpacer /> : null}
                {body}
              </Item>
            )
          })}
        </ItemGroup>
      )}
    </section>
  )
}

/** My request on an approval line: which step it is at, or how it ended. */
function StagedContent({ request, title }: { request: StagedRequest; title: string }) {
  const state = stagedState(request)
  return (
    <ItemContent className="min-w-0">
      <ItemTitle>
        {title}
        <Badge variant={state.tone}>{state.label}</Badge>
      </ItemTitle>
      <ItemDescription>{state.line}</ItemDescription>
      <ItemDescription className="wrap-anywhere">내 사유: {request.justification}</ItemDescription>
    </ItemContent>
  )
}
