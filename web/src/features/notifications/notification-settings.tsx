import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { apiFetch } from '@/lib/api'
import { notificationPreferencesQuery, type NotificationCategory, type NotificationPreferences } from '@/lib/me'

/** What each kind tells about, in the screen's words; the server's own for a kind added later. */
const ABOUT: Partial<Record<NotificationCategory, string>> = {
  security: '로그인과 비밀번호, 인증 수단에 관한 일. 끌 수 없어요.',
  apps: '새로 쓸 수 있는 앱이 생길 때',
  requests: '접근 요청이 오거나 결과가 나올 때',
}

/** Which kinds of notifications a person wants to receive. */
export function NotificationSettings({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const queryClient = useQueryClient()
  const { data, isPending, isFetching, refetch } = useQuery({ ...notificationPreferencesQuery, enabled: open })
  const save = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch('/api/me/notification-preferences', { method: 'PUT', body: JSON.stringify({ categories: { [id]: enabled } }) }),
    // The switch moves at once and goes back if the server says no.
    onMutate: async ({ id, enabled }) => {
      await queryClient.cancelQueries({ queryKey: notificationPreferencesQuery.queryKey })
      const before = queryClient.getQueryData<NotificationPreferences>(notificationPreferencesQuery.queryKey)
      if (before) queryClient.setQueryData(notificationPreferencesQuery.queryKey, { categories: before.categories.map((entry) => (entry.id === id ? { ...entry, enabled } : entry)) })
      return before
    },
    onError: (_error, _change, before) => {
      queryClient.setQueryData(notificationPreferencesQuery.queryKey, before)
      toast.error('저장하지 못했어요.')
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: notificationPreferencesQuery.queryKey }),
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[440px]">
        <DialogHeader>
          <DialogTitle>알림 설정</DialogTitle>
          <DialogDescription>끈 종류는 새 알림이 오지 않아요.</DialogDescription>
        </DialogHeader>
        {isPending ? (
          <div role="status" aria-label="설정을 불러오는 중" className="flex flex-col divide-y">
            {['w-10', 'w-6', 'w-16'].map((width) => (
              <div key={width} className="flex items-center justify-between py-3.5">
                <div className="flex flex-col gap-2">
                  <Skeleton className={`h-3 ${width}`} />
                  <Skeleton className="h-3 w-48" />
                </div>
                <Skeleton className="h-5 w-[34px] rounded-full" />
              </div>
            ))}
          </div>
        ) : !data ? (
          <div className="flex flex-col items-center gap-3 py-8 text-sm text-ink-2">
            설정을 불러오지 못했어요.
            <Button variant="outline" size="sm" disabled={isFetching} onClick={() => refetch()}>
              다시 시도
            </Button>
          </div>
        ) : (
          <div className="-mb-3 flex flex-col divide-y">
            {data.categories.map((entry) => (
              <Field key={entry.id} orientation="horizontal" className="gap-6 py-3.5">
                <FieldContent>
                  <FieldLabel htmlFor={`pref-${entry.id}`}>{entry.label}</FieldLabel>
                  <FieldDescription>{ABOUT[entry.id] ?? entry.description}</FieldDescription>
                </FieldContent>
                <Switch id={`pref-${entry.id}`} checked={entry.enabled} disabled={entry.locked} onCheckedChange={(enabled) => save.mutate({ id: entry.id, enabled })} />
              </Field>
            ))}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}
