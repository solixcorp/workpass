import { useMutation, useQueryClient } from '@tanstack/react-query'
import { LogOutIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { TargetList, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { clearPicks, usePicked, useSelectAll } from '@/lib/selection'
import { ListPickHead, ListRow } from '../pickable'
import { serverText } from '../people-data'
import { Failed, Loading, Nothing, Panel, useUserData } from './shared'

type AppSession = { clientId: string; slug: string | null; applicationName: string; activeTokens: number; lastIssuedAt: string | null; backchannelLogout: boolean }
type RevokeResult = { revokedTokens: number; apps: Array<{ clientId: string; applicationName: string; status: 'sent' | 'failed' | 'not_supported'; httpStatus?: number }> }

const STATUS = { sent: '앱에 알림', failed: '알림 실패', not_supported: '앱에 알릴 수 없음' } as const

/** The apps that hold sign-in tokens for this person, and (with `canEnd`) a way to sign them out of those apps. */
export function AppSessions({ id, canEnd }: { id: string; canEnd: boolean }) {
  const queryClient = useQueryClient()
  const query = useUserData<{ apps: AppSession[] }>(id, 'app-sessions')
  const [target, setTarget] = useState<AppSession | 'all' | null>(null)
  const [result, setResult] = useState<RevokeResult | null>(null)

  const revoke = useMutation({
    mutationFn: (clientId?: string) => apiFetch<RevokeResult>(`/api/admin/users/${id}/app-sessions/revoke`, { method: 'POST', body: JSON.stringify(clientId ? { clientId } : {}) }),
    onSuccess: async (outcome) => {
      setResult(outcome)
      setTarget(null)
      toast.success('앱 로그인 상태를 끝냈어요.')
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users', 'detail', id] })
    },
    onError: (cause: unknown) => {
      setTarget(null)
      toast.error(serverText(cause, '앱에서 로그아웃하지 못했어요.'))
    },
  })

  // Picking: sign the person out of several apps at once, with the same call per app.
  const picks = usePicked()
  const [bulkOpen, setBulkOpen] = useState(false)
  const loaded = query.data?.apps
  const ids = (loaded ?? []).map((app) => app.clientId)
  useSelectAll(() => (canEnd ? ids : []))
  usePrunePicks(loaded ? ids : undefined)
  useEffect(() => clearPicks, [])
  const chosen = (loaded ?? []).filter((app) => picks.has(app.clientId))

  const bulk = useMutation({
    mutationFn: async (targets: AppSession[]) => {
      const outcomes: RevokeResult[] = []
      const run = await runBulk(
        targets,
        async (app) => {
          outcomes.push(await apiFetch<RevokeResult>(`/api/admin/users/${id}/app-sessions/revoke`, { method: 'POST', body: JSON.stringify({ clientId: app.clientId }) }))
        },
        {
          done: (n) => `앱 ${n}개의 로그인 상태를 끝냈어요.`,
          partial: (done, failed) => `앱 ${done}개는 끝냈지만 ${failed}개는 끝내지 못했어요.`,
          failed: '앱 로그인 상태를 끝내지 못했어요.',
        },
      )
      return { outcomes, run }
    },
    onSuccess: ({ outcomes, run }) => {
      if (outcomes.length) {
        setResult({ revokedTokens: outcomes.reduce((sum, entry) => sum + entry.revokedTokens, 0), apps: outcomes.flatMap((entry) => entry.apps) })
      }
      if (!run.failed.length) clearPicks()
      setBulkOpen(false)
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['admin', 'users', 'detail', id] }),
  })

  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="앱 로그인 상태" />
  const apps = query.data.apps
  const busy = revoke.isPending || bulk.isPending

  return (
    <Panel
      title="앱 로그인 상태"
      description={
        canEnd
          ? '앱이 이 사용자의 이름으로 받아 둔 토큰이에요. 끝내면 토큰이 폐기되고, 앱이 로그아웃 주소를 등록해 두었다면 앱에도 알려요. SAML 앱은 앱 쪽 세션을 끝낼 방법이 없어요.'
          : '앱이 이 사용자의 이름으로 받아 둔 토큰이에요.'
      }
      action={
        canEnd && apps.length ? (
          <Button variant="destructive-ghost" size="sm" disabled={busy} onClick={() => setTarget('all')}>
            <LogOutIcon data-icon="inline-start" />
            모든 앱에서 로그아웃
          </Button>
        ) : undefined
      }
    >
      {apps.length === 0 ? (
        <Nothing>토큰을 가진 앱이 없어요.</Nothing>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <ListPickHead pickable={canEnd} ids={ids} label="앱 모두 선택" />
              <TableHead>앱</TableHead>
              <TableHead>유효한 토큰</TableHead>
              <TableHead>마지막 발급</TableHead>
              <TableHead>앱에 알림</TableHead>
              {canEnd ? <TableHead className="w-28" /> : null}
            </TableRow>
          </TableHeader>
          <TableBody>
            {apps.map((app) => (
              <ListRow key={app.clientId} pickable={canEnd} id={app.clientId} label={app.applicationName}>
                <TableCell className="font-medium">{app.applicationName}</TableCell>
                <TableCell className="tabular-nums">{app.activeTokens}</TableCell>
                <TableCell className="whitespace-nowrap text-ink-2 tabular-nums">{app.lastIssuedAt ? formatDateTime(app.lastIssuedAt) : '—'}</TableCell>
                <TableCell>{app.backchannelLogout ? <Badge variant="secondary">가능</Badge> : <Badge variant="outline">없음</Badge>}</TableCell>
                {canEnd ? (
                  <TableCell className="text-right">
                    <Button variant="destructive-ghost" size="sm" disabled={busy} onClick={() => setTarget(app)}>
                      로그아웃
                    </Button>
                  </TableCell>
                ) : null}
              </ListRow>
            ))}
          </TableBody>
        </Table>
      )}
      {result ? (
        <Alert>
          <AlertDescription>
            토큰 {result.revokedTokens}개를 폐기했어요.
            {result.apps.length ? ` ${result.apps.map((entry) => `${entry.applicationName}: ${STATUS[entry.status]}`).join(' · ')}` : ''}
          </AlertDescription>
        </Alert>
      ) : null}
      <AlertDialog open={target !== null} onOpenChange={(open) => !open && !revoke.isPending && setTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{target === 'all' ? '모든 앱에서 로그아웃할까요?' : `${target?.applicationName}에서 로그아웃할까요?`}</AlertDialogTitle>
            <AlertDialogDescription>이 사용자가 앱에 로그인해 둔 상태가 끝나 다음에 앱을 열 때 다시 로그인해야 해요. 이 시스템의 로그인 세션은 그대로예요.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revoke.isPending}>취소</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={revoke.isPending} onClick={(event) => { event.preventDefault(); revoke.mutate(target && target !== 'all' ? target.clientId : undefined) }}>
              로그아웃
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <ConfirmDialog
        open={bulkOpen}
        title={`앱 ${chosen.length}개에서 로그아웃할까요?`}
        description="이 사용자가 고른 앱에 로그인해 둔 상태가 끝나 다음에 앱을 열 때 다시 로그인해야 해요. 이 시스템의 로그인 세션은 그대로예요."
        details={[{ label: '앱', value: <TargetList items={chosen.map((app) => ({ key: app.clientId, label: app.applicationName }))} /> }]}
        confirmLabel="로그아웃"
        pending={bulk.isPending}
        onConfirm={() => bulk.mutate(chosen)}
        onCancel={() => setBulkOpen(false)}
      />
      <SelectionDock count={chosen.length}>
        <SelectionBar count={chosen.length} label="고른 앱" onClear={clearPicks}>
          <BarButton
            icon={LogOutIcon}
            label="로그아웃"
            name="고른 앱에서 로그아웃"
            hotkey={DELETE_KEY}
            danger
            disabled={busy}
            onClick={() => setBulkOpen(true)}
          />
        </SelectionBar>
      </SelectionDock>
    </Panel>
  )
}
