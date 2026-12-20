import { ConfirmAction, ConfirmDialog } from '@/components/confirm-dialog'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { CheckCheckIcon, CheckIcon, Trash2Icon } from 'lucide-react'
import { useState, type MouseEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { PickCheckbox, TargetList, usePickRow, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Paginator } from '@/components/paginator'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { notificationPreferencesQuery, type NotificationCategory, type NotificationPage, type PagedNotification } from '@/lib/me'
import { clearPicks, enterScope, getPicked, pickRange, togglePick, usePicked, useSelectAll, visibleRowIds } from '@/lib/selection'

const CATEGORY_LABELS: Record<NotificationCategory, string> = { security: '보안', apps: '앱', requests: '접근 요청' }

/** Every notification, with filters and pages, and which kinds a person wants to receive. */
export function NotificationsPage() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [category, setCategory] = useState('all')
  const [unreadOnly, setUnreadOnly] = useState(false)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)

  const query = useQuery({
    queryKey: ['me', 'notifications', 'page', category, unreadOnly, page, pageSize],
    queryFn: () => {
      const params = new URLSearchParams({ page: String(page), limit: String(pageSize) })
      if (category !== 'all') params.set('category', category)
      if (unreadOnly) params.set('unread', '1')
      return apiFetch<NotificationPage>(`/api/me/notifications?${params}`)
    },
    placeholderData: keepPreviousData,
  })
  const preferences = useQuery(notificationPreferencesQuery)

  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: ['me', 'notifications'] })
  }
  const markRead = useMutation({
    mutationFn: (ids?: string[]) => apiFetch('/api/me/notifications/read', { method: 'POST', body: JSON.stringify(ids ? { ids } : {}) }),
    onSuccess: refresh,
    onError: () => toast.error('읽음으로 표시하지 못했어요.'),
  })
  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/me/notifications/${id}`, { method: 'DELETE' }),
    onSuccess: refresh,
    onError: () => toast.error('지우지 못했어요.'),
  })
  const clearRead = useMutation({
    mutationFn: () => apiFetch<{ deleted: number }>('/api/me/notifications?read=1', { method: 'DELETE' }),
    onSuccess: async (result) => {
      toast.success(`읽은 알림 ${result.deleted}개를 지웠어요.`)
      setPage(1)
      await refresh()
    },
    onError: () => toast.error('지우지 못했어요.'),
  })
  const savePreference = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch('/api/me/notification-preferences', { method: 'PUT', body: JSON.stringify({ categories: { [id]: enabled } }) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: notificationPreferencesQuery.queryKey }),
    onError: () => toast.error('저장하지 못했어요.'),
  })

  const items = query.data?.notifications ?? []
  const unread = query.data?.unread ?? 0

  // Picking: mark several read or delete them at once, with the same calls as one at a time.
  const picks = usePicked()
  const [bulkDelete, setBulkDelete] = useState(false)
  const ids = items.map((notice) => notice.id)
  useSelectAll(() => ids)
  usePrunePicks(query.data ? ids : undefined)
  const chosen = items.filter((notice) => picks.has(notice.id))
  const chosenUnread = chosen.filter((notice) => !notice.readAt)

  const bulkRead = useMutation({
    // One call for the lot: picks stay on this page, and a page holds at most the 50 ids the call takes.
    mutationFn: (targets: PagedNotification[]) =>
      runBulk(
        [targets.map((notice) => notice.id)],
        (batch) => apiFetch('/api/me/notifications/read', { method: 'POST', body: JSON.stringify({ ids: batch }) }),
        { done: () => `알림 ${targets.length}개를 읽음으로 표시했어요.`, failed: '읽음으로 표시하지 못했어요.' },
      ),
    onSettled: refresh,
  })
  const bulkRemove = useMutation({
    mutationFn: (targets: PagedNotification[]) =>
      runBulk(targets, (notice) => apiFetch(`/api/me/notifications/${notice.id}`, { method: 'DELETE' }), {
        done: (n) => `알림 ${n}개를 지웠어요.`,
        partial: (done, failed) => `알림 ${done}개는 지웠지만 ${failed}개는 지우지 못했어요.`,
        failed: '지우지 못했어요.',
      }),
    onSuccess: (run) => {
      if (!run.failed.length) clearPicks()
      // A page emptied out: step back to the one before, which still has notifications.
      if (run.done.length === items.length && page > 1) setPage(page - 1)
      setBulkDelete(false)
    },
    onSettled: refresh,
  })

  function open(notice: PagedNotification) {
    if (!notice.readAt) markRead.mutate([notice.id])
    if (notice.link) void navigate({ to: notice.link })
  }

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="알림" description={unread ? `읽지 않은 알림 ${unread}개` : '읽지 않은 알림이 없어요.'} />

      <section className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Select value={category} onValueChange={(value) => { setCategory(value); setPage(1) }}>
            <SelectTrigger aria-label="종류" size="sm" className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">모든 종류</SelectItem>
                {(Object.keys(CATEGORY_LABELS) as NotificationCategory[]).map((key) => (
                  <SelectItem key={key} value={key}>
                    {CATEGORY_LABELS[key]}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <Button variant={unreadOnly ? 'secondary' : 'outline'} size="sm" aria-pressed={unreadOnly} onClick={() => { setUnreadOnly(!unreadOnly); setPage(1) }}>
            읽지 않은 것만
          </Button>
          <div className="ml-auto flex items-center gap-2">
            <Button variant="outline" size="sm" disabled={unread === 0 || markRead.isPending} onClick={() => markRead.mutate(undefined)}>
              <CheckCheckIcon data-icon="inline-start" />
              모두 읽음
            </Button>
            <Button variant="outline" size="sm" disabled={clearRead.isPending} onClick={() => clearRead.mutate()}>
              <Trash2Icon data-icon="inline-start" />
              읽은 알림 지우기
            </Button>
          </div>
        </div>

        {query.error ? (
          <Alert variant="destructive">
            <AlertDescription>알림을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : query.isPending ? (
          <Skeleton className="h-48 w-full rounded-lg" />
        ) : items.length === 0 ? (
          <p className="py-8 text-center text-sm text-ink-2">알림이 없어요.</p>
        ) : (
          <>
            <ul data-pick-scope="notifications" className={`flex flex-col divide-y overflow-hidden rounded-lg border transition-opacity ${query.isPlaceholderData ? 'opacity-60' : ''}`}>
              {items.map((notice) => (
                <NoticeRow key={notice.id} id={notice.id} label={notice.title}>
                  <button type="button" data-pick-main="" className="flex min-w-0 flex-1 flex-col gap-1 text-left" onMouseDown={keepTextUnselected} onClick={(event) => pickOr(notice.id, event, () => open(notice))}>
                    <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">
                      {!notice.readAt ? <span className="size-1.5 shrink-0 rounded-full bg-primary" aria-label="읽지 않음" /> : null}
                      {notice.title}
                      <Badge variant="secondary">{CATEGORY_LABELS[notice.category] ?? notice.category}</Badge>
                    </span>
                    <span className="text-[13px] text-ink-2">{notice.body}</span>
                    <span className="text-xs text-ink-3 tabular-nums">{formatDateTime(notice.createdAt)}</span>
                  </button>
                  <ConfirmAction
                    title="이 알림을 지울까요?"
                    description="지운 알림은 다시 볼 수 없어요."
                    details={[{ label: '알림', value: notice.title }, { label: '시각', value: formatDateTime(notice.createdAt) }]}
                    confirmLabel="지우기"
                    onConfirm={() => remove.mutate(notice.id)}
                  >
                    <Button variant="destructive-ghost" size="icon-sm" aria-label="알림 지우기" disabled={remove.isPending || bulkRemove.isPending}>
                      <Trash2Icon />
                    </Button>
                  </ConfirmAction>
                </NoticeRow>
              ))}
            </ul>
            <Paginator page={page} pageSize={pageSize} total={query.data?.total ?? 0} onPage={setPage} onPageSize={(size) => { setPageSize(size); setPage(1) }} sizes={[10, 25, 50]} />
          </>
        )}
      </section>

      <section className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">받을 알림</h2>
          <p className="text-[13px] text-ink-2">끄면 그 종류의 새 알림이 생기지 않아요. 보안 알림은 계정을 지키기 위해 끌 수 없어요.</p>
        </div>
        {preferences.isPending ? (
          <Skeleton className="h-24 w-full rounded-lg" />
        ) : preferences.error ? (
          <Alert variant="destructive">
            <AlertDescription>설정을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : (
          <div className="flex flex-col divide-y rounded-lg border">
            {preferences.data.categories.map((entry) => (
              <Field key={entry.id} orientation="horizontal" className="px-4 py-3">
                <FieldContent>
                  <FieldLabel htmlFor={`pref-${entry.id}`}>{entry.label}</FieldLabel>
                  <FieldDescription>{entry.description}</FieldDescription>
                </FieldContent>
                <Switch id={`pref-${entry.id}`} checked={entry.enabled} disabled={entry.locked || savePreference.isPending} onCheckedChange={(enabled) => savePreference.mutate({ id: entry.id, enabled })} />
              </Field>
            ))}
          </div>
        )}
      </section>

      <ConfirmDialog
        open={bulkDelete}
        title={`알림 ${chosen.length}개를 지울까요?`}
        description="지운 알림은 다시 볼 수 없어요."
        details={[{ label: '알림', value: <TargetList items={chosen.map((notice) => ({ key: notice.id, label: notice.title, hint: formatDateTime(notice.createdAt) }))} /> }]}
        confirmLabel="지우기"
        pending={bulkRemove.isPending}
        onConfirm={() => bulkRemove.mutate(chosen)}
        onCancel={() => setBulkDelete(false)}
      />
      <SelectionDock count={chosen.length}>
        <SelectionBar count={chosen.length} label="고른 알림" onClear={clearPicks}>
          <BarButton
            icon={CheckIcon}
            label="읽음 표시"
            name="읽음으로 표시"
            note={chosenUnread.length ? (chosenUnread.length < chosen.length ? `읽지 않은 ${chosenUnread.length}개만` : null) : '모두 이미 읽었어요'}
            disabled={!chosenUnread.length || bulkRead.isPending}
            onClick={() => bulkRead.mutate(chosenUnread)}
          />
          <BarButton
            icon={Trash2Icon}
            label="지우기"
            name="알림 지우기"
            hotkey={DELETE_KEY}
            danger
            disabled={bulkRemove.isPending || remove.isPending}
            onClick={() => setBulkDelete(true)}
          />
        </SelectionBar>
      </SelectionDock>
    </div>
  )
}

/** One notification: pickable like a table row, its checkbox leading. */
function NoticeRow({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  const pick = usePickRow(id)
  return (
    <li {...pick} className="group/notice flex items-start gap-2 px-4 py-3 transition-colors duration-(--dur-fast) hover:bg-surface-2">
      <span data-pick-cell="" className="flex shrink-0 self-center">
        <PickCheckbox id={id} label={label} />
      </span>
      {children}
    </li>
  )
}

/**
 * The notice itself is one big button, so it carries the row's clicks: ⌘/Ctrl or Shift picks, and
 * while anything is picked a plain click picks too. Otherwise it opens as before.
 */
function pickOr(id: string, event: MouseEvent<HTMLElement>, otherwise: () => void) {
  const picking = event.metaKey || event.ctrlKey || event.shiftKey || getPicked().size > 0
  if (!picking) return otherwise()
  enterScope(event.currentTarget)
  if (event.shiftKey) {
    window.getSelection()?.removeAllRanges()
    pickRange(visibleRowIds(), id)
  } else togglePick(id)
}

/** Shift+click would otherwise select the text between two notices. */
function keepTextUnselected(event: MouseEvent<HTMLElement>) {
  if (event.shiftKey) event.preventDefault()
}
