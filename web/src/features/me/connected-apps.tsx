import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { UnplugIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { scopeLabel } from '@/features/approvals/scopes'

type Connected = { clientId: string; slug: string | null; applicationName: string; activeTokens: number; lastIssuedAt: string | null; consentGrantedAt: string | null; scopes: string[] }

/** Apps the person has allowed to sign them in, with a way to take that back. */
export function ConnectedApps() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['me', 'connected-apps'], queryFn: () => apiFetch<{ apps: Connected[] }>('/api/me/connected-apps') })
  const [target, setTarget] = useState<Connected | null>(null)
  const disconnect = useMutation({
    mutationFn: (app: Connected) => apiFetch(`/api/me/connected-apps/${encodeURIComponent(app.clientId)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('연결을 해제했어요.')
      setTarget(null)
      await queryClient.invalidateQueries({ queryKey: ['me', 'connected-apps'] })
    },
    onError: () => {
      setTarget(null)
      toast.error('해제하지 못했어요.')
    },
  })

  return (
    // The same settings-list section as the rest of 내 정보: a 15px heading, rows in one hairline box.
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">연결된 앱</h2>
      <div className="flex flex-col rounded-lg border bg-card">
        {query.isPending ? (
          <div className="border-b px-5 py-3.5">
            <Skeleton className="h-10 w-full" />
          </div>
        ) : query.error ? (
          <div className="border-b p-3">
            <Alert variant="destructive">
              <AlertDescription>연결된 앱을 불러오지 못했어요.</AlertDescription>
            </Alert>
          </div>
        ) : query.data.apps.length === 0 ? (
          <p className="border-b px-5 py-3.5 text-[13px] text-ink-2">내 계정으로 로그인을 허용한 앱이 없어요.</p>
        ) : (
          query.data.apps.map((app) => (
            <div key={app.clientId} className="flex items-center justify-between gap-4 border-b px-5 py-3.5 last:border-b-0">
              <div className="flex min-w-0 flex-col gap-0.5">
                <span className="truncate text-sm leading-[1.45] font-medium text-ink">{app.applicationName}</span>
                <span className="text-[13px] leading-[1.55] text-ink-2">
                  {app.scopes.map((scope) => scopeLabel(scope).title).join(', ') || '기본 신원 확인'}
                  {app.consentGrantedAt ? ` · ${formatDateTime(app.consentGrantedAt)}에 허용` : ''}
                </span>
              </div>
              <Button variant="destructive-ghost" size="sm" onClick={() => setTarget(app)}>
                <UnplugIcon data-icon="inline-start" />
                연결 해제
              </Button>
            </div>
          ))
        )}
        <p className="px-5 py-3 text-xs text-ink-3">해제하면 그 앱이 받아 둔 토큰이 폐기되고 허용 기록이 지워져서, 다음에 앱을 열 때 다시 허용을 물어요.</p>
      </div>
      <AlertDialog open={target !== null} onOpenChange={(open) => !open && !disconnect.isPending && setTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{target?.applicationName} 연결을 해제할까요?</AlertDialogTitle>
            <AlertDialogDescription>이 앱에서 로그아웃되고, 다시 쓰려면 로그인과 허용을 새로 해야 해요.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={disconnect.isPending}>취소</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={disconnect.isPending} onClick={(event) => { event.preventDefault(); if (target) disconnect.mutate(target) }}>
              해제
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  )
}
