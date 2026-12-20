import { useMutation } from '@tanstack/react-query'
import { CheckIcon, XIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { TargetList } from '@/components/pick'
import { apiFetch } from '@/lib/api'
import { formatDuration, subjectLabel, type AccessRequest } from '@/lib/access-requests'
import { clearPicks, usePicked } from '@/lib/selection'

type Review = { decision: 'approved' | 'denied'; items: AccessRequest[] }

/**
 * The request page's bar, for whichever list holds the picks: approve or deny the requests waiting
 * for my review (one optional note for all, as the single review asks), or cancel my own waiting requests.
 */
export function RequestsBulkBar({ reviews, mine, onDone }: { reviews: readonly AccessRequest[]; mine: readonly AccessRequest[]; onDone: () => Promise<unknown> }) {
  const picked = usePicked()
  const pickedReviews = reviews.filter((request) => picked.has(request.id))
  const pickedMine = mine.filter((request) => picked.has(request.id))

  // What each dialog asks about, kept as asked while it closes.
  const [review, setReview] = useState<Review | null>(null)
  const [reviewOpen, setReviewOpen] = useState(false)
  const [cancelling, setCancelling] = useState<AccessRequest[]>([])
  const [cancelOpen, setCancelOpen] = useState(false)

  const startReview = (decision: Review['decision']) => {
    setReview({ decision, items: pickedReviews })
    setReviewOpen(true)
  }

  const cancel = useMutation({
    mutationFn: (items: AccessRequest[]) =>
      runBulk(items, (request) => apiFetch(`/api/access-requests/${request.id}/cancel`, { method: 'POST', body: '{}' }), {
        done: (n) => `요청 ${n}건을 취소했어요.`,
        partial: (done, failed) => `${done}건은 취소했지만 ${failed}건은 취소하지 못했어요.`,
        failed: '취소하지 못했어요.',
      }),
    onSuccess: (result) => {
      if (!result.failed.length) clearPicks()
    },
    onSettled: async () => {
      setCancelOpen(false)
      await onDone()
    },
  })

  const count = pickedReviews.length || pickedMine.length
  const bar = pickedReviews.length ? (
    <SelectionBar count={pickedReviews.length} unit="건" label="고른 검토 요청" onClear={clearPicks}>
      <BarButton icon={CheckIcon} label="승인" onClick={() => startReview('approved')} />
      <BarButton icon={XIcon} label="거절" hotkey={DELETE_KEY} danger onClick={() => startReview('denied')} />
    </SelectionBar>
  ) : pickedMine.length ? (
    <SelectionBar count={pickedMine.length} unit="건" label="고른 내 요청" onClear={clearPicks}>
      <BarButton
        icon={XIcon}
        label="요청 취소"
        hotkey={DELETE_KEY}
        danger
        disabled={cancel.isPending}
        onClick={() => {
          setCancelling(pickedMine)
          setCancelOpen(true)
        }}
      />
    </SelectionBar>
  ) : null

  return (
    <>
      <SelectionDock count={count}>{bar}</SelectionDock>
      <BulkReviewDialog review={review} open={reviewOpen} onClose={() => setReviewOpen(false)} onDone={onDone} />
      <ConfirmDialog
        open={cancelOpen}
        title={`접근 요청 ${cancelling.length}건을 취소할까요?`}
        description="취소하면 검토가 중단돼요. 다시 필요하면 새로 요청해야 해요."
        details={[
          {
            label: '앱',
            value: <TargetList unit="건" items={cancelling.map((request) => ({ key: request.id, label: subjectLabel(request.subject, request.displayName) }))} />,
          },
        ]}
        confirmLabel="요청 취소"
        pending={cancel.isPending}
        onConfirm={() => cancel.mutate(cancelling)}
        onCancel={() => setCancelOpen(false)}
      />
    </>
  )
}

/** Approves or denies the picked requests with one optional note, as the single review dialog does for one. */
function BulkReviewDialog({ review, open, onClose, onDone }: { review: Review | null; open: boolean; onClose: () => void; onDone: () => Promise<unknown> }) {
  const [note, setNote] = useState('')

  const submit = useMutation({
    mutationFn: async (job: Review) => {
      const text = note.trim() || undefined
      let applied = 0
      return runBulk(
        job.items,
        async (request) => {
          const result = await apiFetch<{ statusApplied: string | null }>(`/api/access-requests/${request.id}/review`, {
            method: 'POST',
            body: JSON.stringify({ decision: job.decision, note: text }),
          })
          if (result.statusApplied) applied += 1
        },
        job.decision === 'denied'
          ? {
              done: (n) => `요청 ${n}건을 거절했어요.`,
              partial: (done, failed) => `${done}건은 거절했지만 ${failed}건은 거절하지 못했어요.`,
              failed: '거절하지 못했어요.',
            }
          : {
              done: (n) =>
                applied === n
                  ? `요청 ${n}건을 승인했어요.`
                  : applied
                    ? `${n}건 중 ${applied}건을 승인했어요. 나머지는 다른 검토자의 승인을 기다려요.`
                    : `${n}건의 승인을 기록했어요. 다른 검토자의 승인을 기다려요.`,
              partial: (done, failed) => `${done}건은 처리했지만 ${failed}건은 처리하지 못했어요.`,
              failed: '승인하지 못했어요.',
            },
      )
    },
    onSuccess: (result) => {
      if (!result.failed.length) clearPicks()
      setNote('')
    },
    onSettled: async () => {
      onClose()
      await onDone()
    },
  })

  const approving = review?.decision === 'approved'
  const verb = approving ? '승인' : '거절'

  function send(event: FormEvent) {
    event.preventDefault()
    if (review) submit.mutate(review)
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !submit.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            요청 {review?.items.length ?? 0}건 {verb}
          </DialogTitle>
          <DialogDescription>
            {approving
              ? '승인하면 요청한 기간 동안 사용자가 앱을 열 수 있어요. 승인이 더 필요한 요청은 내 승인만 기록돼요.'
              : '거절하면 요청이 바로 닫혀요.'}
          </DialogDescription>
        </DialogHeader>
        {review ? (
          <div className="rounded-md border bg-tint px-3.5 py-3 text-[13px]">
            <TargetList
              unit="건"
              items={review.items.map((request) => ({
                key: request.id,
                label: subjectLabel(request.subject, request.displayName),
                hint: `요청 기간 ${formatDuration(request.requestedExpirySeconds)}`,
              }))}
            />
          </div>
        ) : null}
        <form id="bulk-review" onSubmit={send} noValidate>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="bulk-review-note">메모 (선택)</FieldLabel>
              <Textarea id="bulk-review-note" rows={3} maxLength={500} value={note} onChange={(event) => setNote(event.target.value)} />
              <FieldDescription>고른 요청 모두에 같은 메모가 남아요.</FieldDescription>
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={submit.isPending}>
            취소
          </Button>
          <Button type="submit" form="bulk-review" variant={approving ? 'default' : 'destructive'} disabled={submit.isPending || !review}>
            {submit.isPending ? <Spinner data-icon="inline-start" /> : null}
            {verb}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
