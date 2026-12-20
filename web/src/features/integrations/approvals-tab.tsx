import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PickAllHead, PickRow, TargetList, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'
import { clearPicks, usePicked, useSelectAll } from '@/lib/selection'

type Approval = { uri: string; inUseBy: Array<{ clientId: string; applicationName: string }> }
const message = (error: unknown, fallback: string) => (error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : fallback)

/** The addresses an app may be sent a sign-out notice at. Only addresses listed here can be saved on an app. */
export function ApprovalsTab() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['admin', 'integrations', 'logout-approvals'], queryFn: () => apiFetch<{ approvals: Approval[] }>('/api/admin/oidc-logout-approvals') })
  const [uri, setUri] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'integrations', 'logout-approvals'] })

  const add = useMutation({
    mutationFn: () => apiFetch('/api/admin/oidc-logout-approvals', { method: 'POST', body: JSON.stringify({ uri: uri.trim() }) }),
    onSuccess: async () => {
      setUri('')
      setFailure(null)
      toast.success('주소를 승인했어요.')
      await refresh()
    },
    onError: (error) => setFailure(message(error, '승인하지 못했어요.')),
  })
  const remove = useMutation({
    mutationFn: (value: string) => apiFetch(`/api/admin/oidc-logout-approvals?uri=${encodeURIComponent(value)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('승인을 뺐어요.')
      await refresh()
    },
    onError: (error) => toast.error(message(error, '빼지 못했어요.')),
  })

  // Picking: take several approvals back at once. An address an app still uses stays, as it does one by one.
  const picks = usePicked()
  const [bulkOpen, setBulkOpen] = useState(false)
  const approvals = query.data?.approvals
  const ids = (approvals ?? []).map((approval) => approval.uri)
  useSelectAll(() => ids)
  usePrunePicks(approvals ? ids : undefined)
  useEffect(() => clearPicks, [])
  const chosen = (approvals ?? []).filter((approval) => picks.has(approval.uri))
  const removable = chosen.filter((approval) => approval.inUseBy.length === 0)

  const bulkRemove = useMutation({
    mutationFn: (targets: Approval[]) =>
      runBulk(
        targets,
        (approval) => apiFetch(`/api/admin/oidc-logout-approvals?uri=${encodeURIComponent(approval.uri)}`, { method: 'DELETE' }),
        {
          done: (n) => `주소 ${n}개의 승인을 뺐어요.`,
          partial: (done, failed) => `주소 ${done}개는 승인을 뺐지만 ${failed}개는 빼지 못했어요.`,
          failed: '승인을 빼지 못했어요.',
        },
        (done) =>
          Promise.all(done.map((approval) => apiFetch('/api/admin/oidc-logout-approvals', { method: 'POST', body: JSON.stringify({ uri: approval.uri }) }))).finally(refresh),
      ),
    onSuccess: (run) => {
      if (!run.failed.length) clearPicks()
      setBulkOpen(false)
    },
    onSettled: refresh,
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    if (uri.trim()) add.mutate()
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="max-w-2xl text-[13px] text-ink-2">
        앱을 로그아웃시킬 때 이 시스템이 로그아웃 토큰을 보내는 주소예요. 여기서 승인한 공개 https 주소만 OIDC 앱의 ‘백채널 로그아웃 주소’로 저장할 수 있어요. 앱이 쓰고 있는 주소는 승인을 뺄 수 없어요.
      </p>
      <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
        <Input aria-label="승인할 주소" className="max-w-md flex-1" placeholder="https://app.example.com/backchannel-logout" autoComplete="off" spellCheck={false} value={uri} onChange={(event) => setUri(event.target.value)} />
        <Button type="submit" disabled={add.isPending || !uri.trim()}>
          {add.isPending ? <Spinner data-icon="inline-start" /> : <PlusIcon data-icon="inline-start" />}
          승인
        </Button>
      </form>
      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      {query.isPending ? (
        <Skeleton className="h-24 w-full rounded-md" />
      ) : query.error ? (
        <Alert variant="destructive">
          <AlertDescription>승인 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : query.data.approvals.length === 0 ? (
        <p className="py-8 text-center text-sm text-ink-2">승인한 주소가 없어요.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={ids} label="승인한 주소 모두 선택" />
              <TableHead>주소</TableHead>
              <TableHead>쓰는 앱</TableHead>
              <TableHead className="w-16" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {query.data.approvals.map((approval) => (
              <PickRow key={approval.uri} id={approval.uri} label={approval.uri}>
                <TableCell className="break-all font-mono text-xs">{approval.uri}</TableCell>
                <TableCell>
                  <div className="flex flex-wrap gap-1">
                    {approval.inUseBy.length ? approval.inUseBy.map((app) => <Badge key={app.clientId} variant="secondary">{app.applicationName}</Badge>) : <span className="text-xs text-ink-3">쓰는 앱 없음</span>}
                  </div>
                </TableCell>
                <TableCell className="text-right">
                  <Button variant="ghost" size="icon-sm" aria-label="승인 빼기" disabled={approval.inUseBy.length > 0 || remove.isPending || bulkRemove.isPending} title={approval.inUseBy.length ? '앱이 쓰고 있어 뺄 수 없어요' : undefined} onClick={() => remove.mutate(approval.uri)}>
                    <Trash2Icon />
                  </Button>
                </TableCell>
              </PickRow>
            ))}
          </TableBody>
        </Table>
      )}
      <ConfirmDialog
        open={bulkOpen}
        title={`주소 ${removable.length}개의 승인을 뺄까요?`}
        description={
          removable.length < chosen.length
            ? `앱이 쓰고 있는 ${chosen.length - removable.length}개는 빼지 않아요. 승인을 뺀 주소는 OIDC 앱의 백채널 로그아웃 주소로 저장할 수 없게 돼요.`
            : '승인을 뺀 주소는 OIDC 앱의 백채널 로그아웃 주소로 저장할 수 없게 돼요.'
        }
        details={[{ label: '주소', value: <TargetList items={removable.map((approval) => ({ key: approval.uri, label: <span className="font-mono text-xs">{approval.uri}</span> }))} /> }]}
        confirmLabel="승인 빼기"
        pending={bulkRemove.isPending}
        onConfirm={() => bulkRemove.mutate(removable)}
        onCancel={() => setBulkOpen(false)}
      />
      <SelectionDock count={chosen.length}>
        <SelectionBar count={chosen.length} label="고른 주소" onClear={clearPicks}>
          <BarButton
            icon={Trash2Icon}
            label="승인 빼기"
            hotkey={DELETE_KEY}
            danger
            note={removable.length ? (removable.length < chosen.length ? `쓰는 앱이 없는 ${removable.length}개만` : null) : '앱이 쓰고 있어 뺄 수 없어요'}
            disabled={!removable.length || bulkRemove.isPending || remove.isPending}
            onClick={() => setBulkOpen(true)}
          />
        </SelectionBar>
      </SelectionDock>
    </div>
  )
}
