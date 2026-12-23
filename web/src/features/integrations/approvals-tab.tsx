import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PickAllHead, PickRow, TargetList, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { clearPicks, usePicked, useSelectAll } from '@/lib/selection'
import { httpsOrigin, serverText } from './forms'
import { DeleteButton, FormFailure, ListState, SectionHeading } from './hub-parts'

type Approval = { uri: string; inUseBy: Array<{ clientId: string; applicationName: string }> }

const path = '/api/admin/oidc-logout-approvals'
const key = ['admin', 'integrations', 'logout-approvals'] as const
const IN_USE = '앱이 쓰고 있어 뺄 수 없어요.'

/** The addresses an app may be sent a sign-out notice at. Only addresses listed here can be saved on an app. */
export function ApprovalsTab() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ approvals: Approval[] }>(path) })
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<Approval | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'integrations'] })

  const remove = useMutation({
    mutationFn: (value: string) => apiFetch(`${path}?uri=${encodeURIComponent(value)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      setRemoving(null)
      toast.success('승인을 뺐어요.')
      await refresh()
    },
    onError: (error) => {
      setRemoving(null)
      toast.error(serverText(error, '승인을 빼지 못했어요.'))
    },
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
        (approval) => apiFetch(`${path}?uri=${encodeURIComponent(approval.uri)}`, { method: 'DELETE' }),
        {
          done: (n) => `주소 ${n}개의 승인을 뺐어요.`,
          partial: (done, failed) => `주소 ${done}개는 승인을 뺐지만 ${failed}개는 빼지 못했어요.`,
          failed: '승인을 빼지 못했어요.',
        },
        (done) =>
          Promise.all(done.map((approval) => apiFetch(path, { method: 'POST', body: JSON.stringify({ uri: approval.uri }) }))).finally(refresh),
      ),
    onSuccess: (run) => {
      if (!run.failed.length) clearPicks()
      setBulkOpen(false)
    },
    onSettled: refresh,
  })

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        title="로그아웃 주소 승인 (OIDC 백채널)"
        description="사용자가 로그아웃하면 WorkPass가 앱에 알려 주는 주소예요. 여기서 승인한 주소만 OIDC 앱의 ‘백채널 로그아웃 주소’로 저장할 수 있어요."
        action={
          <Button variant="outline" size="sm" onClick={() => setAdding(true)}>
            <PlusIcon data-icon="inline-start" />
            주소 승인
          </Button>
        }
      />
      <ListState
        query={query}
        failed="승인한 주소를 불러오지 못했어요."
        empty={ids.length === 0}
        emptyTitle="승인한 주소가 없어요"
        emptyDescription="앱 개발자에게 받은 백채널 로그아웃 주소를 승인하세요."
      >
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
            {approvals?.map((approval) => (
              <PickRow key={approval.uri} id={approval.uri} label={approval.uri}>
                <TableCell className="font-mono text-xs break-all whitespace-normal">{approval.uri}</TableCell>
                <TableCell className="whitespace-normal">
                  {approval.inUseBy.length ? (
                    <div className="flex flex-wrap gap-1">
                      {approval.inUseBy.map((app) => (
                        <Badge key={app.clientId} variant="secondary">
                          {app.applicationName}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <span className="text-xs text-ink-3">없음</span>
                  )}
                </TableCell>
                <TableCell className="text-right">
                  <DeleteButton
                    label={`${approval.uri} 승인 빼기`}
                    blocked={approval.inUseBy.length ? IN_USE : null}
                    disabled={remove.isPending || bulkRemove.isPending}
                    onClick={() => setRemoving(approval)}
                  />
                </TableCell>
              </PickRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      {adding ? <ApproveDialog onClose={() => setAdding(false)} onSaved={refresh} /> : null}
      <ConfirmDialog
        open={removing !== null}
        title="이 주소의 승인을 뺄까요?"
        description="승인을 뺀 주소는 OIDC 앱의 백채널 로그아웃 주소로 저장할 수 없게 돼요."
        details={removing ? [{ label: '주소', value: <span className="font-mono text-xs break-all">{removing.uri}</span> }] : undefined}
        confirmLabel="승인 빼기"
        pending={remove.isPending}
        onConfirm={() => removing && remove.mutate(removing.uri)}
        onCancel={() => setRemoving(null)}
      />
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
            note={removable.length ? (removable.length < chosen.length ? `쓰는 앱이 없는 ${removable.length}개만` : null) : IN_USE}
            disabled={!removable.length || bulkRemove.isPending || remove.isPending}
            onClick={() => setBulkOpen(true)}
          />
        </SelectionBar>
      </SelectionDock>
    </section>
  )
}

function ApproveDialog({ onClose, onSaved }: { onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [uri, setUri] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const add = useMutation({
    mutationFn: () => apiFetch(path, { method: 'POST', body: JSON.stringify({ uri: uri.trim() }) }),
    onSuccess: async () => {
      toast.success('주소를 승인했어요.')
      await onSaved()
      onClose()
    },
    onError: (error) => setFailure(serverText(error, '승인하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const valid = httpsOrigin(uri) !== null
    setFailure(valid ? null : '주소는 https://로 시작해야 해요.')
    if (valid) add.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !add.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>로그아웃 주소 승인</DialogTitle>
          <DialogDescription>승인한 뒤 앱의 로그인 방식에서 이 주소를 고르거나 적으면 돼요.</DialogDescription>
        </DialogHeader>
        <form id="approve-form" noValidate onSubmit={submit}>
          <Field>
            <FieldLabel htmlFor="approve-uri">주소</FieldLabel>
            <Input
              id="approve-uri"
              type="url"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://app.example.com/backchannel-logout"
              value={uri}
              onChange={(event) => setUri(event.target.value)}
            />
            <FieldDescription>인터넷에서 닿는 https 주소만 승인할 수 있어요. IP 주소는 쓸 수 없어요.</FieldDescription>
          </Field>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={add.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="approve-form" disabled={add.isPending || !uri.trim()}>
            {add.isPending ? <Spinner data-icon="inline-start" /> : null}
            승인
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
