import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckIcon, ShieldOffIcon } from 'lucide-react'
import { useRef, useState, type FormEvent } from 'react'
import { PickItem, TargetList, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { useGroupNames } from '@/features/admin/governance-data'
import { apiFetch } from '@/lib/api'
import { accessLabel, dropFromInbox, dueState, groupByCampaign, reviewInboxQuery, type CertificationDecision, type CertificationItem } from '@/lib/certifications'
import { formatDateTime } from '@/lib/format'
import { sessionQuery } from '@/lib/queries'
import { clearPicks, setPicked, usePicked } from '@/lib/selection'

type Job = { decision: CertificationDecision; items: CertificationItem[] }
type Decided = { item: CertificationItem; decision: CertificationDecision }

/** Rows of one review shown at first; a review of a large group does not bury the rest of the page. */
const FIRST = 20

/** The access I was asked to look over: each person's is kept or taken back, one by one or several at once. */
export function CertificationReviewsSection() {
  const queryClient = useQueryClient()
  const { data: inbox } = useQuery(reviewInboxQuery)
  const { data: session } = useQuery(sessionQuery)
  const groupNames = useGroupNames()
  const picked = usePicked()
  // The server lists only what is still open, so what was decided is remembered while the page is open.
  const [decided, setDecided] = useState<Decided[]>([])
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  // Kept as asked while the dialog closes.
  const [job, setJob] = useState<Job | null>(null)
  const [open, setOpen] = useState(false)

  const items = inbox?.items ?? []
  const campaigns = groupByCampaign(items)
  usePrunePicks(inbox ? items.map((item) => item.id) : undefined)

  const ask = (decision: CertificationDecision, chosen: CertificationItem[]) => {
    setJob({ decision, items: chosen })
    setOpen(true)
  }
  const chosen = items.filter((item) => picked.has(item.id))
  const access = (item: CertificationItem) => accessLabel(item, groupNames)

  if (!items.length && !decided.length) return null

  const finished = groupByCampaign(decided.map((entry) => entry.item)).filter((campaign) => !campaigns.some((going) => going.id === campaign.id))

  return (
    <section className="flex flex-col gap-3" aria-labelledby="certification-reviews">
      <div className="flex flex-col gap-1">
        <h2 id="certification-reviews" className="text-md font-semibold tracking-[-0.01em] text-ink">
          검토할 권한
        </h2>
        <p className="text-[13px] text-ink-2">아직 필요한 권한이면 유지하고, 더는 필요 없으면 회수하세요. 한 번 정하면 이 검토에서는 바꿀 수 없어요.</p>
      </div>
      <div className="flex flex-col gap-6" data-pick-scope="certifications">
        {campaigns.map((campaign) => {
          const due = dueState(campaign.dueAt)
          const done = decided.filter((entry) => entry.item.campaignId === campaign.id)
          const shown = expanded.has(campaign.id) ? campaign.items : campaign.items.slice(0, FIRST)
          const ids = campaign.items.map((item) => item.id)
          const all = ids.every((id) => picked.has(id))
          return (
            <div key={campaign.id} className="flex flex-col gap-2">
              <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-1.5">
                <div className="flex min-w-0 flex-[1_1_260px] flex-col gap-0.5">
                  <h3 className="text-sm font-medium wrap-anywhere text-ink">{campaign.name}</h3>
                  {campaign.description ? <p className="text-[13px] wrap-anywhere whitespace-pre-line text-ink-2">{campaign.description}</p> : null}
                  <p className="text-[13px] text-ink-2 tabular-nums" aria-live="polite">
                    {campaign.items.length}건 남음{done.length ? ` · 방금 ${done.length}건 확인` : ''} · {formatDateTime(campaign.dueAt)}까지 ·{' '}
                    <span className={due.tone === 'late' ? 'font-medium text-danger-text' : due.tone === 'soon' ? 'font-medium text-warn-text' : undefined}>{due.text}</span>
                  </p>
                </div>
                {campaign.items.length > 1 ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      if (all) return clearPicks()
                      setExpanded(new Set([...expanded, campaign.id]))
                      setPicked(ids)
                    }}
                  >
                    {all ? '선택 해제' : '모두 선택'}
                  </Button>
                ) : null}
              </div>
              <ItemGroup className="gap-2">
                {shown.map((item) => (
                  <PickItem key={item.id} id={item.id} label={`${item.userName}, ${access(item)}`} variant="outline">
                    <ItemContent className="min-w-0 basis-40">
                      <ItemTitle>
                        {item.userName}
                        {item.userEmail === session?.user.email ? <Badge variant="outline">나</Badge> : null}
                      </ItemTitle>
                      <ItemDescription className="wrap-anywhere">{item.userEmail}</ItemDescription>
                      <ItemDescription>{access(item)}</ItemDescription>
                    </ItemContent>
                    <ItemActions>
                      <Button variant="outline" size="sm" aria-label={`${item.userName} 권한 회수`} onClick={() => ask('revoked', [item])}>
                        <ShieldOffIcon data-icon="inline-start" />
                        회수
                      </Button>
                      <Button size="sm" aria-label={`${item.userName} 권한 유지`} onClick={() => ask('certified', [item])}>
                        <CheckIcon data-icon="inline-start" />
                        유지
                      </Button>
                    </ItemActions>
                  </PickItem>
                ))}
              </ItemGroup>
              {campaign.items.length > shown.length ? (
                <Button variant="ghost" size="sm" className="self-center" onClick={() => setExpanded(new Set([...expanded, campaign.id]))}>
                  나머지 {campaign.items.length - shown.length}건 보기
                </Button>
              ) : null}
            </div>
          )
        })}
      </div>
      {items.length >= 200 ? <p className="text-[13px] text-ink-2">한 번에 200건까지 보여 줘요. 확인하면 다음 항목이 이어서 나타나요.</p> : null}
      {finished.map((campaign) => (
        <p key={campaign.id} className="text-[13px] text-ink-2" role="status">
          ‘{campaign.name}’ 검토를 모두 마쳤어요.
        </p>
      ))}
      {decided.length ? <DecidedList decided={decided} access={access} /> : null}

      <SelectionDock count={chosen.length}>
        {chosen.length ? (
          <SelectionBar count={chosen.length} unit="건" label="고른 권한" onClear={clearPicks}>
            <BarButton icon={CheckIcon} label="유지" onClick={() => ask('certified', chosen)} />
            <BarButton icon={ShieldOffIcon} label="회수" hotkey={DELETE_KEY} danger onClick={() => ask('revoked', chosen)} />
          </SelectionBar>
        ) : null}
      </SelectionDock>
      <Dialog open={open} onOpenChange={(next) => !next && setOpen(false)}>
        {job ? (
          <DecisionDialog
            key={`${job.decision}:${job.items.map((item) => item.id).join()}`}
            job={job}
            access={access}
            onClose={() => setOpen(false)}
            onDecided={(done) => {
              setDecided((current) => [...done.map((item) => ({ item, decision: job.decision })), ...current])
              dropFromInbox(queryClient, done.map((item) => item.id))
            }}
          />
        ) : null}
      </Dialog>
    </section>
  )
}

function DecidedList({ decided, access }: { decided: Decided[]; access: (item: CertificationItem) => string }) {
  const [open, setOpen] = useState(false)
  const kept = decided.filter((entry) => entry.decision === 'certified').length
  return (
    <div className="flex flex-col gap-2">
      <Button variant="ghost" size="sm" className="self-start" aria-expanded={open} onClick={() => setOpen(!open)}>
        방금 확인한 {decided.length}건 {open ? '접기' : '보기'} (유지 {kept} · 회수 {decided.length - kept})
      </Button>
      {open ? (
        <ul className="flex flex-col divide-y rounded-lg border text-[13px]">
          {decided.map(({ item, decision }) => (
            <li key={item.id} className="flex items-center justify-between gap-3 px-4 py-2.5">
              <span className="min-w-0">
                <span className="font-medium text-ink">{item.userName}</span> <span className="text-ink-2">{access(item)}</span>
              </span>
              <Badge variant={decision === 'certified' ? 'success' : 'secondary'}>{decision === 'certified' ? '유지' : '회수'}</Badge>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}

/** Says who and what before anything happens. Keeping is one more Enter; taking back starts in the reason. */
function DecisionDialog({
  job,
  access,
  onClose,
  onDecided,
}: {
  job: Job
  access: (item: CertificationItem) => string
  onClose: () => void
  onDecided: (items: CertificationItem[]) => void
}) {
  const queryClient = useQueryClient()
  const [note, setNote] = useState('')
  const confirm = useRef<HTMLButtonElement>(null)
  const reason = useRef<HTMLTextAreaElement>(null)
  const keeping = job.decision === 'certified'
  const verb = keeping ? '유지' : '회수'
  const count = job.items.length
  const one = count === 1 ? job.items[0]! : null

  const decide = useMutation({
    mutationFn: () =>
      runBulk(
        job.items,
        (item) =>
          apiFetch(`/api/iga/certifications/${item.campaignId}/items/${item.id}/decide`, {
            method: 'POST',
            body: JSON.stringify({ decision: job.decision, note: note.trim() || undefined }),
          }),
        {
          done: (n) => (one ? `${one.userName} 님의 권한을 ${verb}했어요.` : `권한 ${n}건을 ${verb}했어요.`),
          partial: (done, failed) => `${done}건은 ${verb}했지만 ${failed}건은 처리하지 못했어요. 이미 끝난 검토인지 확인해 주세요.`,
          failed: '처리하지 못했어요. 이미 정했거나 끝난 검토일 수 있어요.',
        },
      ),
    onSuccess: ({ done, failed }) => {
      onDecided(done)
      if (!failed.length) clearPicks()
    },
    onSettled: () => {
      onClose()
      return queryClient.invalidateQueries({ queryKey: reviewInboxQuery.queryKey })
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!decide.isPending) decide.mutate()
  }

  const groups = job.items.some((item) => item.entitlementKind === 'group_member')
  const grants = job.items.some((item) => item.entitlementKind === 'temporal_grant')

  return (
    <DialogContent
      className="sm:max-w-md"
      onEscapeKeyDown={(event) => decide.isPending && event.preventDefault()}
      onInteractOutside={(event) => decide.isPending && event.preventDefault()}
      onOpenAutoFocus={(event) => {
        event.preventDefault()
        ;(keeping ? confirm.current : reason.current)?.focus()
      }}
    >
      <DialogHeader>
        <DialogTitle>{one ? `${one.userName} 님의 권한을 ${verb}할까요?` : `권한 ${count}건을 ${verb}할까요?`}</DialogTitle>
        <DialogDescription>
          {keeping
            ? '지금 권한을 그대로 두고, 확인했다는 기록을 남겨요.'
            : [
                groups ? '그룹에서 바로 빠져요. 이 그룹으로 열던 다른 앱도 함께 못 쓰게 돼요.' : '',
                grants ? '잠시 허용한 접근은 바로 끝나요.' : '',
              ]
                .filter(Boolean)
                .join(' ')}
        </DialogDescription>
      </DialogHeader>
      <div className="rounded-md border bg-tint px-3.5 py-3 text-[13px]">
        <TargetList unit="건" items={job.items.map((item) => ({ key: item.id, label: `${item.userName} (${item.userEmail})`, hint: access(item) }))} />
      </div>
      <form id="certification-decision" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="certification-note">{keeping ? '메모 (선택)' : '회수하는 이유 (선택)'}</FieldLabel>
            <Textarea id="certification-note" ref={reason} rows={2} maxLength={2000} value={note} onChange={(event) => setNote(event.target.value)} />
            <FieldDescription>검토 기록에 남아요.{one ? '' : ' 고른 항목 모두에 같은 내용이 남아요.'}</FieldDescription>
          </Field>
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={decide.isPending}>
          취소
        </Button>
        <Button ref={confirm} type="submit" form="certification-decision" variant={keeping ? 'default' : 'destructive'} disabled={decide.isPending}>
          {decide.isPending ? <Spinner data-icon="inline-start" /> : null}
          {verb}
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}
