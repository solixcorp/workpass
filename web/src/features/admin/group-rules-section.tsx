import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PencilIcon, RefreshCwIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatWhen } from '@/lib/format'
import { describeCondition, type GroupRule, type ReconcileResult } from '@/lib/group-rules'
import { GroupRuleDialog } from './group-rule-dialog'
import { OpenRow, RowMenu } from './list-parts'
import { directoryGroupsQuery, groupRulesKey, serverText } from './people-data'

/** What a run did, in memberships: one person can enter several groups. */
const outcome = ({ added, removed }: ReconcileResult) =>
  added || removed
    ? [added ? `${added.toLocaleString('ko-KR')}건 추가` : '', removed ? `${removed.toLocaleString('ko-KR')}건 제외` : ''].filter(Boolean).join(', ')
    : '바뀐 멤버 없음'

type Asking = { kind: 'on' | 'off' | 'delete'; rule: GroupRule } | { kind: 'all' } | null

/** Rules that keep groups filled. For the full administrator only, as on the server. */
export function GroupRulesSection({ createOpen, onCreateOpenChange }: { createOpen: boolean; onCreateOpenChange: (open: boolean) => void }) {
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState<GroupRule | null>(null)
  const [asking, setAsking] = useState<Asking>(null)
  /** What the open question is about, kept while its dialog closes. */
  const [asked, setAsked] = useState<Asking>(null)
  const ask = (next: Asking) => {
    setAsked(next)
    setAsking(next)
  }

  const rules = useQuery({ queryKey: groupRulesKey, queryFn: () => apiFetch<{ rules: GroupRule[] }>('/api/admin/group-rules') })
  const groups = useQuery(directoryGroupsQuery)
  const groupNames = new Map((groups.data?.groups ?? []).map((group) => [group.id, group.name]))
  const list = rules.data?.rules ?? []
  const on = list.filter((rule) => rule.enabled)

  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: groupRulesKey }),
      // The members of any group may have changed.
      queryClient.invalidateQueries({ queryKey: ['admin', 'group'] }),
      queryClient.invalidateQueries({ queryKey: ['admin', 'users'] }),
    ])

  const toggle = useMutation({
    mutationFn: ({ rule, enabled }: { rule: GroupRule; enabled: boolean }) =>
      apiFetch<ReconcileResult>(`/api/admin/group-rules/${rule.id}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: (result, { enabled }) => toast.success(`규칙을 ${enabled ? '켰어요' : '껐어요'}. 그룹 멤버: ${outcome(result)}`),
    onError: (cause: unknown) => toast.error(serverText(cause, '규칙을 켜거나 끄지 못했어요.')),
    onSettled: () => {
      setAsking(null)
      return refresh()
    },
  })

  const remove = useMutation({
    mutationFn: (rule: GroupRule) => apiFetch(`/api/admin/group-rules/${rule.id}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('규칙을 삭제했어요.'),
    onError: (cause: unknown) => toast.error(serverText(cause, '규칙을 삭제하지 못했어요.')),
    onSettled: () => {
      setAsking(null)
      return refresh()
    },
  })

  const reconcile = useMutation({
    mutationFn: () => apiFetch<ReconcileResult>('/api/admin/group-rules/reconcile', { method: 'POST' }),
    onSettled: () => {
      setAsking(null)
      return refresh()
    },
  })

  const rule = asked && asked.kind !== 'all' ? asked.rule : null
  const targets = (entry: GroupRule) => entry.targetGroupIds.map((id) => groupNames.get(id) ?? '삭제된 그룹')

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-ink-2">켜 둔 규칙은 5분마다 모든 사용자를 다시 확인해 그룹 멤버를 맞춰요.</p>
        {on.length ? (
          <Button variant="outline" size="sm" disabled={reconcile.isPending} onClick={() => ask({ kind: 'all' })}>
            {reconcile.isPending ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
            지금 모두 적용
          </Button>
        ) : null}
      </div>

      {reconcile.error ? (
        <Alert variant="destructive">
          <AlertDescription>{serverText(reconcile.error, '규칙을 모두 적용하지 못했어요. 일부만 바뀌었을 수 있으니 잠시 후 다시 시도하세요.')}</AlertDescription>
        </Alert>
      ) : reconcile.data ? (
        <Alert role="status">
          <AlertDescription>
            사용자 {reconcile.data.evaluatedUsers.toLocaleString('ko-KR')}명을 확인했어요. 그룹 멤버: {outcome(reconcile.data)}
          </AlertDescription>
        </Alert>
      ) : null}

      {rules.error ? (
        <Alert variant="destructive">
          <AlertDescription>{serverText(rules.error, '규칙을 불러오지 못했어요.')}</AlertDescription>
        </Alert>
      ) : rules.isPending ? (
        <div className="flex flex-col gap-2">
          {Array.from({ length: 3 }, (_, index) => (
            <Skeleton key={index} className="h-12 rounded-md" />
          ))}
        </div>
      ) : list.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>자동 배정 규칙이 없어요</EmptyTitle>
            <EmptyDescription>이메일 도메인이나 사용자 속성으로 조건을 정하면, 맞는 사용자가 그룹에 자동으로 들어가요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>사용</TableHead>
              <TableHead>규칙</TableHead>
              <TableHead>넣을 그룹</TableHead>
              <TableHead className="max-md:hidden">마지막 적용</TableHead>
              <TableHead className="w-px">
                <span className="sr-only">더 보기</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {list.map((entry) => (
              <OpenRow key={entry.id} pickable={false} id={entry.id} label={entry.name} onOpen={() => groups.data && setEditing(entry)}>
                <TableCell className="w-14">
                  <Switch
                    checked={entry.enabled}
                    aria-label={`${entry.name} 규칙 사용`}
                    disabled={toggle.isPending}
                    onCheckedChange={(next) => ask({ kind: next ? 'on' : 'off', rule: entry })}
                  />
                </TableCell>
                <TableCell className="min-w-44 whitespace-normal sm:min-w-64">
                  <div className="flex flex-col items-start gap-0.5">
                    <button type="button" disabled={!groups.data} className="text-left font-medium text-ink underline-offset-4 hover:underline" onClick={() => setEditing(entry)}>
                      {entry.name}
                    </button>
                    <span className="text-xs break-words text-ink-2">
                      {entry.conditions.map(describeCondition).join(entry.matchMode === 'all' ? ' 그리고 ' : ' 또는 ')}
                    </span>
                    {entry.excludedUserIds.length ? <span className="text-xs text-ink-3">{entry.excludedUserIds.length}명은 넣지 않아요.</span> : null}
                  </div>
                </TableCell>
                <TableCell className="whitespace-normal">
                  {groups.isPending ? (
                    <Skeleton className="h-5 w-20 rounded-md" />
                  ) : (
                    <span className="flex flex-wrap gap-1">
                      {targets(entry).map((name, index) => (
                        <Badge key={entry.targetGroupIds[index]} variant={groupNames.has(entry.targetGroupIds[index]!) ? 'secondary' : 'outline'}>{name}</Badge>
                      ))}
                    </span>
                  )}
                </TableCell>
                <TableCell className="whitespace-nowrap text-ink-2 tabular-nums max-md:hidden" title={entry.lastEvaluatedAt ? formatDateTime(entry.lastEvaluatedAt) : undefined}>
                  {entry.lastEvaluatedAt ? formatWhen(entry.lastEvaluatedAt) : '아직 없음'}
                </TableCell>
                <TableCell className="w-px text-right">
                  <RowMenu label={entry.name}>
                    <DropdownMenuItem disabled={!groups.data} onSelect={() => setEditing(entry)}>
                      <PencilIcon />
                      수정
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem variant="destructive" disabled={entry.enabled} onSelect={() => ask({ kind: 'delete', rule: entry })}>
                      <Trash2Icon />
                      <span className="flex flex-col">
                        삭제
                        {entry.enabled ? <span className="text-xs">먼저 꺼야 삭제할 수 있어요.</span> : null}
                      </span>
                    </DropdownMenuItem>
                  </RowMenu>
                </TableCell>
              </OpenRow>
            ))}
          </TableBody>
        </Table>
      )}

      {createOpen && groups.data ? <GroupRuleDialog rule={null} groups={groups.data.groups} onClose={() => onCreateOpenChange(false)} /> : null}
      {editing && groups.data ? <GroupRuleDialog key={editing.id} rule={editing} groups={groups.data.groups} onClose={() => setEditing(null)} /> : null}

      <Ask
        open={asking?.kind === 'on'}
        title={`${rule?.name ?? ''} 규칙을 켤까요?`}
        description={`켜면 바로 적용돼요. 조건에 맞는 사용자가 ${rule ? targets(rule).join(', ') : ''} 그룹에 들어가고, 그 그룹으로 여는 앱을 쓸 수 있게 돼요.`}
        confirmLabel="켜기"
        pending={toggle.isPending}
        onConfirm={() => rule && toggle.mutate({ rule, enabled: true })}
        onCancel={() => setAsking(null)}
      />
      <Ask
        open={asking?.kind === 'off'}
        title={`${rule?.name ?? ''} 규칙을 끌까요?`}
        description={
          rule?.removeWhenUnmatched
            ? '이 규칙이 넣은 멤버가 바로 그룹에서 빠지고, 그 그룹으로 받던 앱 접근도 사라져요. 직접 넣은 멤버는 그대로 있어요.'
            : '새 사용자를 더 넣지 않아요. 이 규칙이 이미 넣은 멤버는 그룹에 남아요.'
        }
        confirmLabel="끄기"
        destructive={rule?.removeWhenUnmatched}
        pending={toggle.isPending}
        onConfirm={() => rule && toggle.mutate({ rule, enabled: false })}
        onCancel={() => setAsking(null)}
      />
      <Ask
        open={asking?.kind === 'all'}
        title="규칙을 지금 모두 적용할까요?"
        description={`켜져 있는 규칙 ${on.length}개로 모든 사용자를 다시 확인해요. 조건에 맞는 사용자는 그룹에 들어가요. 조건에서 벗어난 사용자는 그 규칙이 빼기로 정해져 있을 때만 빠지고, 직접 넣은 멤버는 그대로 있어요. 사용자가 많으면 시간이 걸려요.`}
        confirmLabel="모두 적용"
        pending={reconcile.isPending}
        onConfirm={() => reconcile.mutate()}
        onCancel={() => setAsking(null)}
      />
      <ConfirmDialog
        open={asking?.kind === 'delete'}
        title="이 규칙을 삭제할까요?"
        description="되돌릴 수 없어요. 규칙을 지워도 지금 그룹에 있는 멤버는 바뀌지 않아요."
        details={rule ? [{ label: '규칙', value: rule.name }, { label: '넣을 그룹', value: targets(rule).join(', ') }] : []}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => rule && remove.mutate(rule)}
        onCancel={() => setAsking(null)}
      />
    </div>
  )
}

/** A confirmation for something that is not a deletion, so its button is red only when members leave. */
function Ask({
  open,
  title,
  description,
  confirmLabel,
  destructive = false,
  pending,
  onConfirm,
  onCancel,
}: {
  open: boolean
  title: string
  description: string
  confirmLabel: string
  destructive?: boolean
  pending: boolean
  onConfirm: () => void
  onCancel: () => void
}) {
  return (
    <AlertDialog open={open} onOpenChange={(next) => !next && !pending && onCancel()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>취소</AlertDialogCancel>
          <AlertDialogAction
            variant={destructive ? 'destructive' : 'default'}
            disabled={pending}
            onClick={(event) => {
              event.preventDefault()
              onConfirm()
            }}
          >
            {pending ? <Spinner data-icon="inline-start" /> : null}
            {confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
