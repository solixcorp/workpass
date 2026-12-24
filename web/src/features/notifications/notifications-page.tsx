import { cn } from 'cn'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { CheckIcon, EllipsisIcon, SettingsIcon, Trash2Icon } from 'lucide-react'
import { useMemo, useState, type MouseEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmAction, ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Paginator } from '@/components/paginator'
import { PickCheckbox, TargetList, usePickRow, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { apiFetch } from '@/lib/api'
import { readNotifications, type NotificationCategory, type NotificationPage, type PagedNotification } from '@/lib/me'
import { clearPicks, enterScope, getPicked, pickRange, setPicked, togglePick, usePicked, useSelectAll, visibleRowIds } from '@/lib/selection'
import { assignedApp, exactTime, noticeTime, noticeWords, pageDays } from './notice'
import { AppMark, NoticeMark, NoticeSkeletons, NoticeTime, UnreadDot } from './notice-row'
import { DETAIL, titleClass, useAppsByName, useNow, type AppsByName } from './notice-shared'
import { NotificationSettings } from './notification-settings'
import { TOUCH } from '@/features/portal/touch'

const CATEGORY_LABELS: Record<NotificationCategory, string> = { security: '보안', apps: '앱', requests: '접근 요청' }

/** Every notification by day, with filters and pages; single ones can be picked, read and deleted. */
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
  const apps = useAppsByName()
  const now = useNow()
  const [settings, setSettings] = useState(false)
  const [clearing, setClearing] = useState(false)

  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: ['me', 'notifications'] })
  }
  const markRead = useMutation({
    mutationFn: (ids?: string[]) => readNotifications(ids),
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
      toast.success(result.deleted ? `읽은 알림 ${result.deleted}개를 지웠어요.` : '지울 알림이 없어요.')
      setPage(1)
      setClearing(false)
      await refresh()
    },
    onError: () => toast.error('지우지 못했어요.'),
  })
  const items = query.data?.notifications ?? []
  const unread = query.data?.unread ?? 0
  const days = useMemo(() => pageDays(query.data?.notifications ?? [], now), [query.data, now])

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
        (batch) => readNotifications(batch),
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
    // A new app opens right away, as from the launcher; one that is gone from there leads to 내 앱.
    const app = assignedApp(notice)
    const launchUrl = app ? apps.get(app)?.launchUrl : null
    if (launchUrl) window.open(launchUrl, '_blank', 'noopener,noreferrer')
    else if (notice.link) void navigate({ to: notice.link })
  }

  const filtered = unreadOnly || category !== 'all'
  const row = { now, apps, removing: remove.isPending || bulkRemove.isPending, onOpen: open, onRemove: (id: string) => remove.mutate(id) }

  return (
    <div className={cn('mx-auto flex w-full max-w-3xl flex-col gap-6', TOUCH)}>
      <PageHeader
        title="알림"
        className="[&_h1]:basis-24"
        description={query.data ? (unread ? `읽지 않은 알림 ${unread}개` : '모두 읽었어요.') : undefined}
        actions={
          <>
            {unread > 0 ? (
              <Button
                variant="outline"
                size="sm"
                disabled={markRead.isPending}
                onClick={() => {
                  // The button goes away with the last unread notice: the keyboard goes on from the page.
                  document.getElementById('main-content')?.focus({ preventScroll: true })
                  markRead.mutate(undefined)
                }}
              >
                모두 읽음
              </Button>
            ) : null}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon-sm" aria-label="더 보기">
                  <EllipsisIcon />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onSelect={() => setSettings(true)}>
                  <SettingsIcon />
                  알림 설정
                </DropdownMenuItem>
                <DropdownMenuItem disabled={!query.data} onSelect={() => setClearing(true)}>
                  <Trash2Icon />
                  읽은 알림 지우기
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      />

      <Tabs value={category} onValueChange={(value) => { setCategory(value); setPage(1) }} className="gap-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList aria-label="종류">
            <TabsTrigger value="all">전체</TabsTrigger>
            {(Object.keys(CATEGORY_LABELS) as NotificationCategory[]).map((key) => (
              <TabsTrigger key={key} value={key}>
                {CATEGORY_LABELS[key]}
              </TabsTrigger>
            ))}
          </TabsList>
          <label className="flex cursor-pointer items-center gap-2 text-[13px] text-ink-2">
            읽지 않은 것만
            <Switch size="sm" checked={unreadOnly} onCheckedChange={(checked) => { setUnreadOnly(checked); setPage(1) }} />
          </label>
        </div>

        <TabsContent value={category} tabIndex={-1} className="flex flex-col gap-6">
          {query.isPending ? (
            <NoticeSkeletons count={6} />
          ) : !query.data ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>알림을 불러오지 못했어요</EmptyTitle>
              </EmptyHeader>
              <EmptyContent>
                <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => query.refetch()}>
                  다시 시도
                </Button>
              </EmptyContent>
            </Empty>
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{unreadOnly ? '읽지 않은 알림이 없어요' : filtered ? `${CATEGORY_LABELS[category as NotificationCategory]} 알림이 없어요` : '아직 알림이 없어요'}</EmptyTitle>
                {filtered ? null : <EmptyDescription>새 앱, 접근 요청, 보안 소식을 여기서 알려 드려요.</EmptyDescription>}
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <div data-pick-scope="notifications" className={`flex flex-col gap-6 transition-opacity ${query.isPlaceholderData ? 'opacity-60' : ''}`}>
                {days.map((day) => (
                  <section key={day.id} aria-labelledby={`day-${day.id}`} className="flex flex-col gap-1">
                    <h2 id={`day-${day.id}`} className="text-md font-semibold tracking-[-0.01em] text-ink">
                      {day.label}
                    </h2>
                    <div className="flex flex-col gap-0.5">
                      {day.blocks.map((block) =>
                        block.apps ? <AppRun key={block.id} notices={block.notices} {...row} /> : <NoticeRow key={block.id} notice={block.notices[0]!} {...row} />,
                      )}
                    </div>
                  </section>
                ))}
              </div>
              <Paginator page={page} pageSize={pageSize} total={query.data.total} onPage={setPage} onPageSize={(size) => { setPageSize(size); setPage(1) }} sizes={[10, 25, 50]} />
            </>
          )}
        </TabsContent>
      </Tabs>

      <NotificationSettings open={settings} onOpenChange={setSettings} />
      <ConfirmDialog
        open={clearing}
        title="읽은 알림을 모두 지울까요?"
        description="다른 페이지에 있는 것까지 지워요. 지운 알림은 다시 볼 수 없어요."
        confirmLabel="지우기"
        pending={clearRead.isPending}
        onConfirm={() => clearRead.mutate()}
        onCancel={() => setClearing(false)}
      />
      <ConfirmDialog
        open={bulkDelete}
        title={`알림 ${chosen.length}개를 지울까요?`}
        description="지운 알림은 다시 볼 수 없어요."
        details={[{ label: '알림', value: <TargetList items={chosen.map((notice) => ({ key: notice.id, label: noticeWords(notice).title, hint: noticeTime(notice.createdAt, now) }))} /> }]}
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

type RowProps = {
  now: number
  apps: AppsByName
  removing: boolean
  onOpen: (notice: PagedNotification) => void
  onRemove: (id: string) => void
}

/** The checkboxes stand in a column of their own; on a wide page it hangs left of the text, in the margin. */
const HANG = '-mx-3 lg:-ml-10'
const MAIN = 'flex min-w-0 flex-1 text-left outline-none before:absolute before:inset-0 before:rounded-[inherit] focus-visible:before:outline-2 focus-visible:before:-outline-offset-2 focus-visible:before:outline-(--ring-color)'

/** One notification: pickable like a table row, its checkbox leading. */
function NoticeRow({ notice, now, apps, removing, onOpen, onRemove }: RowProps & { notice: PagedNotification }) {
  const pick = usePickRow(notice.id)
  const { title, detail, mark, app, attention } = noticeWords(notice)
  const unread = !notice.readAt
  return (
    <div {...pick} className={`group/notice relative flex gap-2.5 rounded-md px-3 py-2.5 hover:bg-surface-2 ${HANG}`}>
      <span data-pick-cell="" className="relative z-1 flex h-9 shrink-0 items-center">
        <PickCheckbox id={notice.id} label={title} />
      </span>
      <button type="button" data-pick-main="" className={`${MAIN} gap-3`} onMouseDown={keepTextUnselected} onClick={(event) => pickOr(notice.id, event, () => onOpen(notice))}>
        <NoticeMark mark={mark} app={app} warn={attention && unread} apps={apps} />
        <span className="flex min-w-0 flex-1 flex-col justify-center gap-0.5">
          <span className={titleClass(unread)}>{title}</span>
          {detail ? <span className={DETAIL}>{detail}</span> : null}
        </span>
      </button>
      <span className={`flex shrink-0 items-center gap-2 ${detail ? 'h-5' : 'h-9'}`}>
        <RemoveButton notice={notice} title={title} disabled={removing} onRemove={onRemove} />
        <NoticeTime at={notice.createdAt} now={now} underHeading className="relative z-1" />
        <UnreadDot unread={unread} />
      </span>
    </div>
  )
}

const APPS_SHOWN = 6

/** New apps of about the same time: said once, then each app for itself, to open, pick or delete. */
function AppRun({ notices, ...props }: RowProps & { notices: PagedNotification[] }) {
  const picked = usePicked()
  const ids = notices.map((notice) => notice.id)
  const count = ids.filter((id) => picked.has(id)).length
  const all = count === ids.length
  const newest = notices[0]!
  // A burst of new apps would fill the screen. Anything picked keeps the whole run in sight.
  const [unfolded, setUnfolded] = useState(false)
  const shown = unfolded || count > 0 ? notices : notices.slice(0, APPS_SHOWN)
  return (
    <div className="flex flex-col py-2">
      <div className={`flex items-center gap-2.5 px-3 pb-1.5 hover:[&_[data-pick-box]]:opacity-100! ${HANG}`}>
        <span data-pick-cell="" className="flex shrink-0">
          <Checkbox
            data-pick-box=""
            checked={all ? true : count ? 'indeterminate' : false}
            aria-label="함께 온 새 앱 알림 모두 선택"
            onClick={(event) => {
              event.preventDefault()
              enterScope(event.currentTarget)
              const current = getPicked()
              setPicked(all ? [...current].filter((id) => !ids.includes(id)) : [...current, ...ids])
            }}
          />
        </span>
        <span className="min-w-0 flex-1 text-sm text-ink-2">새로 쓸 수 있는 앱</span>
        <span className="flex items-center gap-2">
          <NoticeTime at={newest.createdAt} now={props.now} underHeading />
          <UnreadDot unread={notices.some((notice) => !notice.readAt)} />
        </span>
      </div>
      <div className={`grid grid-cols-2 gap-0.5 sm:grid-cols-3 ${HANG}`}>
        {shown.map((notice) => (
          <AppCell key={notice.id} notice={notice} {...props} />
        ))}
      </div>
      {shown.length < notices.length ? (
        <Button variant="ghost" size="sm" className="mt-1 self-start" onClick={() => setUnfolded(true)}>
          {notices.length - shown.length}개 더 보기
        </Button>
      ) : null}
    </div>
  )
}

function AppCell({ notice, apps, removing, onOpen, onRemove }: RowProps & { notice: PagedNotification }) {
  const pick = usePickRow(notice.id)
  const name = assignedApp(notice)!
  const { title } = noticeWords(notice)
  const unread = !notice.readAt
  return (
    <div {...pick} className="group/notice relative flex min-w-0 items-center gap-2.5 rounded-md px-3 py-2 hover:bg-surface-2">
      <span data-pick-cell="" className="relative z-1 flex shrink-0">
        <PickCheckbox id={notice.id} label={title} />
      </span>
      <button type="button" data-pick-main="" aria-label={unread ? `${title}, 읽지 않음` : title} className={`${MAIN} items-center gap-2.5`} onMouseDown={keepTextUnselected} onClick={(event) => pickOr(notice.id, event, () => onOpen(notice))}>
        <AppMark name={name} apps={apps} />
        <span className={`line-clamp-2 ${titleClass(unread)}`}>{name}</span>
      </button>
      <RemoveButton notice={notice} title={title} disabled={removing} onRemove={onRemove} />
    </div>
  )
}

/** Out of sight until the row is under the pointer or has the focus. On touch screens the checkboxes lead to 지우기. */
function RemoveButton({ notice, title, disabled, onRemove }: { notice: PagedNotification; title: string; disabled: boolean; onRemove: (id: string) => void }) {
  return (
    <ConfirmAction
      title="이 알림을 지울까요?"
      description="지운 알림은 다시 볼 수 없어요."
      details={[{ label: '알림', value: title }, { label: '시각', value: exactTime(notice.createdAt) }]}
      confirmLabel="지우기"
      onConfirm={() => onRemove(notice.id)}
    >
      <Button
        variant="ghost"
        size="icon-sm"
        aria-label={`${title} 지우기`}
        disabled={disabled}
        className="z-1 text-ink-3 opacity-0 group-focus-within/notice:opacity-100 group-hover/notice:opacity-100 focus-visible:opacity-100 data-[state=open]:opacity-100 [@media(hover:none)]:hidden"
      >
        <Trash2Icon />
      </Button>
    </ConfirmAction>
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
