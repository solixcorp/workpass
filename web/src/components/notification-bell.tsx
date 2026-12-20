import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { BellIcon, CheckCheckIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { notificationsQuery } from '@/lib/me'

/** The bell in the header: unread count, and a panel with the newest notifications. */
export function NotificationBell() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const { data, isPending, error } = useQuery(notificationsQuery)
  const unread = data?.unread ?? 0

  const markRead = useMutation({
    mutationFn: (ids?: string[]) => apiFetch('/api/me/notifications/read', { method: 'POST', body: JSON.stringify(ids ? { ids } : {}) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: notificationsQuery.queryKey }),
    onError: () => toast.error('읽음으로 표시하지 못했어요.'),
  })

  return (
    <>
      <Button variant="ghost" size="icon" className="relative" aria-label={unread ? `알림 ${unread}개` : '알림'} onClick={() => setOpen(true)}>
        <BellIcon />
        {unread > 0 ? (
          <span className="absolute top-[3px] left-[19px] flex h-4 min-w-4 items-center justify-center rounded-full bg-danger-solid px-1 text-[10px] leading-none font-semibold text-white tabular-nums ring-2 ring-background">
            {unread > 9 ? '9+' : unread}
          </span>
        ) : null}
      </Button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent className="w-full sm:max-w-[400px]">
          <SheetHeader>
            <SheetTitle>알림</SheetTitle>
            <SheetDescription>{error ? '알림을 불러오지 못했어요.' : unread ? `읽지 않은 알림 ${unread}개` : '새 알림이 없어요.'}</SheetDescription>
          </SheetHeader>
          <div className="flex flex-1 flex-col gap-1 overflow-y-auto px-5 pb-5">
            <div className="flex flex-wrap items-center gap-2 pb-2">
              <Button variant="outline" size="sm" onClick={() => { setOpen(false); void navigate({ to: '/notifications' }) }}>
                모두 보기·알림 설정
              </Button>
              {unread > 0 ? (
                <Button variant="ghost" size="sm" disabled={markRead.isPending} onClick={() => markRead.mutate(undefined)}>
                  <CheckCheckIcon data-icon="inline-start" />
                  모두 읽음
                </Button>
              ) : null}
            </div>
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>알림을 불러오지 못했어요. 잠시 뒤에 다시 열어 보세요.</AlertDescription>
              </Alert>
            ) : isPending ? (
              <div className="flex flex-col gap-1">
                {Array.from({ length: 3 }, (_, index) => (
                  <Skeleton key={index} className="h-16 w-full rounded-md" />
                ))}
              </div>
            ) : (data?.notifications ?? []).length === 0 ? (
              <p className="py-12 text-center text-sm text-ink-2">알림이 없어요.</p>
            ) : (
              data!.notifications.map((notice) => (
                <button
                  key={notice.id}
                  type="button"
                  className="-mx-2.5 flex flex-col gap-0.5 rounded-md px-2.5 py-2.5 text-left transition-colors duration-(--dur-fast) hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color) active:bg-surface-3"
                  onClick={() => {
                    if (!notice.readAt) markRead.mutate([notice.id])
                    if (notice.link) {
                      setOpen(false)
                      void navigate({ to: notice.link })
                    }
                  }}
                >
                  <span className={notice.readAt ? 'flex items-center gap-2 text-sm text-ink-2' : 'flex items-center gap-2 text-sm font-medium text-ink'}>
                    {!notice.readAt ? <span className="size-1.5 shrink-0 rounded-full bg-primary" aria-label="읽지 않음" /> : null}
                    {notice.title}
                  </span>
                  <span className="text-[13px] text-ink-2">{notice.body}</span>
                  <span className="text-xs text-ink-3 tabular-nums">{formatDateTime(notice.createdAt)}</span>
                </button>
              ))
            )}
          </div>
        </SheetContent>
      </Sheet>
    </>
  )
}
