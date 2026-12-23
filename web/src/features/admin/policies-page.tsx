import { ConfirmAction } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { toast } from 'sonner'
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
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'
import { summarize, TARGET_INFO, TYPE_INFO, type Binding, type Policy } from '@/lib/policies'
import { BindingDialog } from './policy-binding-dialog'
import { BindingEditDialog } from './policy-binding-edit-dialog'
import { NotificationRules, useNotificationRules } from './notification-rules'
import { PolicyDialog } from './policy-dialog'
import { PickAllHead, PickRow, usePrunePicks } from '@/components/pick'
import { getPicked, useSelectAll, visibleRowIds } from '@/lib/selection'
import { BindingsBulkBar, PoliciesBulkBar } from './policies-bulk-bar'
import { DeleteButton } from '@/features/integrations/hub-parts'
import { koreanText } from '@/lib/governance'
import { useAdminAccess } from '@/lib/use-admin-access'

const policiesKey = ['admin', 'policies'] as const
const bindingsKey = ['admin', 'policy-bindings'] as const

const fetchPolicies = async () => (await apiFetch<{ policies: Policy[] }>('/api/admin/policies')).policies
const fetchBindings = async () => (await apiFetch<{ bindings: Binding[] }>('/api/admin/policy-bindings')).bindings

/** What a connection applies: its policy, or the group or user condition it carries. */
function bindingPolicy(binding: Binding) {
  return binding.policyName ?? (binding.bindGroupId ? '그룹 조건' : binding.bindUserId ? '사용자 조건' : '—')
}

export function PoliciesPage() {
  const { can } = useAdminAccess()
  // An auditor reads the policies only: the connections, the notification rules and every change are the full administrator's.
  if (!can('GET', '/api/admin/policy-bindings')) {
    return (
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
        <PageHeader title="정책" description="로그인과 앱에 적용할 수 있는 판정 규칙이에요. 어디에 연결됐는지는 최고 관리자만 볼 수 있어요." />
        <PolicyReadList />
      </div>
    )
  }
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader title="정책" description="판정 규칙을 만들고 로그인, 앱, 알림 규칙에 연결해요." />
      <PolicyList />
      <BindingList />
      <NotificationRules />
      <PolicyPicks />
    </div>
  )
}

function PolicyName({ policy }: { policy: Policy }) {
  return (
    <TableCell className="font-medium">
      {policy.name}
      {policy.name === 'workpass-password-rules' ? <span className="block text-xs font-normal text-ink-3">설정 화면의 비밀번호 규칙이 관리해요</span> : null}
    </TableCell>
  )
}

function PolicyReadList() {
  const { data, isPending, error } = useQuery({ queryKey: policiesKey, queryFn: fetchPolicies })
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>정책을 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  if (isPending) return <Skeleton className="h-24 rounded-lg" />
  if (data.length === 0) return <p className="py-8 text-center text-sm text-ink-2">정책이 없어요.</p>
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>이름</TableHead>
          <TableHead>유형</TableHead>
          <TableHead>내용</TableHead>
          <TableHead>상태</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {data.map((policy) => (
          <TableRow key={policy.id}>
            <PolicyName policy={policy} />
            <TableCell>
              <Badge variant="outline">{TYPE_INFO[policy.type]?.label ?? policy.type}</Badge>
            </TableCell>
            <TableCell className="max-w-sm whitespace-normal text-ink-2">{summarize(policy)}</TableCell>
            <TableCell className="whitespace-nowrap text-ink-2">{policy.enabled ? '켜짐' : '꺼짐'}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

function PolicyList() {
  const queryClient = useQueryClient()
  const bindings = useQuery({ queryKey: bindingsKey, queryFn: fetchBindings })
  const bound = useMemo(() => new Set(bindings.data?.map((binding) => binding.policyId).filter(Boolean)), [bindings.data])
  const { data, isPending, error } = useQuery({ queryKey: policiesKey, queryFn: fetchPolicies })
  const ids = useMemo(() => data?.map((policy) => policy.id) ?? [], [data])
  const [dialog, setDialog] = useState<{ policy: Policy | null } | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Policy | null>(null)

  const toggle = useMutation({
    mutationFn: ({ policy, enabled }: { policy: Policy; enabled: boolean }) =>
      apiFetch(`/api/admin/policies/${policy.id}`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: policiesKey }),
    onError: (cause: unknown) => toast.error(koreanText(cause, '상태를 바꾸지 못했어요.')),
  })

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/policies/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      setPendingDelete(null)
      toast.success('정책을 삭제했어요.')
      await queryClient.invalidateQueries({ queryKey: policiesKey })
    },
    onError: (cause: unknown) => {
      setPendingDelete(null)
      toast.error(cause instanceof ApiError && cause.status === 409 ? '아직 연결된 정책이라 삭제할 수 없어요. 먼저 연결을 해제하세요.' : koreanText(cause, '정책을 삭제하지 못했어요.'))
    },
  })

  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">정책</h2>
          <p className="text-[13px] text-ink-2">판정 규칙이에요. 만든 뒤 아래에서 로그인이나 앱에 연결해야 적용돼요.</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => setDialog({ policy: null })}>
          <PlusIcon data-icon="inline-start" />정책 추가
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>정책을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-24 rounded-lg" />
      ) : data!.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>정책이 없어요</EmptyTitle>
            <EmptyDescription>평판, 위치, 비밀번호 만료 같은 규칙을 만들어 로그인이나 앱에 연결할 수 있어요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={ids} label="정책 모두 선택" />
              <TableHead>이름</TableHead>
              <TableHead>유형</TableHead>
              <TableHead>내용</TableHead>
              <TableHead className="sticky right-0 bg-background">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data!.map((policy) => (
              <PickRow key={policy.id} id={policy.id} label={policy.name}>
                <PolicyName policy={policy} />
                <TableCell>
                  <Badge variant="outline">{TYPE_INFO[policy.type]?.label ?? policy.type}</Badge>
                </TableCell>
                <TableCell className="max-w-sm truncate text-ink-2">{summarize(policy)}</TableCell>
                <TableCell className="whitespace-nowrap sticky right-0 bg-background">
                  <div className="flex items-center justify-end gap-2">
                    <Switch
                      aria-label={`${policy.name} 사용`}
                      checked={policy.enabled}
                      disabled={toggle.isPending}
                      onCheckedChange={(enabled) => toggle.mutate({ policy, enabled })}
                    />
                    <Button variant="outline" size="sm" aria-label={`${policy.name} 편집`} onClick={() => setDialog({ policy })}>
                      편집
                    </Button>
                    <DeleteButton
                      label={`${policy.name} 삭제`}
                      blocked={bound.has(policy.id) ? '먼저 아래에서 연결을 해제해야 삭제할 수 있어요.' : null}
                      disabled={remove.isPending}
                      onClick={() => setPendingDelete(policy)}
                    />
                  </div>
                </TableCell>
              </PickRow>
            ))}
          </TableBody>
        </Table>
      )}
      <PolicyDialog state={dialog} onClose={() => setDialog(null)} />
      <AlertDialog open={pendingDelete !== null} onOpenChange={(open) => !open && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{pendingDelete?.name} 정책을 삭제할까요?</AlertDialogTitle>
            <AlertDialogDescription>되돌릴 수 없어요. 다시 쓰려면 새로 만들어야 해요.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>취소</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={remove.isPending}
              onClick={(event) => {
                event.preventDefault()
                if (pendingDelete) remove.mutate(pendingDelete.id)
              }}
            >
              삭제
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  )
}

function BindingList() {
  const queryClient = useQueryClient()
  const policies = useQuery({ queryKey: policiesKey, queryFn: fetchPolicies })
  const { data, isPending, error } = useQuery({ queryKey: bindingsKey, queryFn: fetchBindings })
  const ids = useMemo(() => data?.map((binding) => binding.id) ?? [], [data])
  const rules = useNotificationRules()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<Binding | null>(null)

  const toggle = useMutation({
    mutationFn: ({ binding, enabled }: { binding: Binding; enabled: boolean }) =>
      apiFetch(`/api/admin/policy-bindings/${binding.id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: bindingsKey }),
    onError: (cause: unknown) => toast.error(koreanText(cause, '상태를 바꾸지 못했어요.')),
  })

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/policy-bindings/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('연결을 해제했어요.')
      await queryClient.invalidateQueries({ queryKey: bindingsKey })
    },
    onError: (cause: unknown) => toast.error(koreanText(cause, '해제하지 못했어요.')),
  })

  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">연결</h2>
          <p className="text-[13px] text-ink-2">
            정책이 언제 검사되는지 정해요. 같은 대상에 여러 개를 연결하면 순서대로 검사해요.
          </p>
        </div>
        <Button variant="outline" size="sm" disabled={(policies.data ?? []).length === 0} onClick={() => setOpen(true)}>
          <PlusIcon data-icon="inline-start" />연결 추가
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>연결을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-24 rounded-lg" />
      ) : data!.length === 0 ? (
        <p className="py-8 text-center text-sm text-ink-2">연결된 정책이 없어요.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={ids} label="연결 모두 선택" />
              <TableHead>대상</TableHead>
              <TableHead>정책</TableHead>
              <TableHead>순서</TableHead>
              <TableHead>동작</TableHead>
              <TableHead className="sticky right-0 bg-background">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data!.map((binding) => (
              <PickRow key={binding.id} id={binding.id} label={`${TARGET_INFO[binding.target]?.label ?? binding.target} ${bindingPolicy(binding)} 연결`}>
                <TableCell>
                  <div className="flex flex-col">
                    <span className="font-medium">{TARGET_INFO[binding.target]?.label ?? binding.target}</span>
                    <span className="font-mono text-xs text-ink-3">
                      {binding.target === 'notification_rule'
                        ? (rules.data?.find((rule) => rule.id === binding.targetRef)?.name ?? binding.targetRef)
                        : binding.targetRef}
                    </span>
                  </div>
                </TableCell>
                <TableCell>{bindingPolicy(binding)}</TableCell>
                <TableCell className="tabular-nums">{binding.orderIndex}</TableCell>
                <TableCell className="text-ink-2">
                  {binding.negate ? '결과 뒤집기 · ' : ''}오류 시 {binding.failureResult === 'pass' ? '통과' : '거절'}
                </TableCell>
                <TableCell className="whitespace-nowrap sticky right-0 bg-background">
                  <div className="flex items-center justify-end gap-2">
                    <Switch
                      aria-label={`${TARGET_INFO[binding.target]?.label ?? binding.target} ${bindingPolicy(binding)} 연결 사용`}
                      checked={binding.enabled}
                      disabled={toggle.isPending}
                      onCheckedChange={(enabled) => toggle.mutate({ binding, enabled })}
                    />
                    <Button variant="ghost" size="icon-sm" aria-label="연결 설정 수정" onClick={() => setEditing(binding)}>
                      <PencilIcon />
                    </Button>
                    <ConfirmAction
                      title="이 정책 연결을 해제할까요?"
                      description="연결을 해제하면 이 정책이 더 이상 적용되지 않아요. 다시 켜려면 새로 연결해야 해요."
                      confirmLabel="해제"
                      onConfirm={() => remove.mutate(binding.id)}
                    >
                      <Button variant="ghost" size="icon-sm" aria-label="연결 해제">
                        <Trash2Icon />
                      </Button>
                    </ConfirmAction>
                  </div>
                </TableCell>
              </PickRow>
            ))}
          </TableBody>
        </Table>
      )}
      <BindingDialog open={open} onOpenChange={setOpen} policies={policies.data ?? []} />
      <BindingEditDialog binding={editing} onClose={() => setEditing(null)} />
    </section>
  )
}

/**
 * The picks of the page's two tables (each its own list, so picking in one lets go of the other's):
 * ⌘A takes the list being picked in, policies when nothing is, and each list's bar rises from the
 * foot of the page.
 */
function PolicyPicks() {
  const policies = useQuery({ queryKey: policiesKey, queryFn: fetchPolicies })
  const bindings = useQuery({ queryKey: bindingsKey, queryFn: fetchBindings })
  const rules = useNotificationRules()
  const policyIds = useMemo(() => policies.data?.map((policy) => policy.id) ?? [], [policies.data])
  const bindingIds = useMemo(() => bindings.data?.map((binding) => binding.id) ?? [], [bindings.data])

  useSelectAll(() => {
    const picked = getPicked()
    if (bindingIds.some((id) => picked.has(id))) return bindingIds
    // Another list of the page (notification rules) is being picked in: its rows.
    if (picked.size && !policyIds.some((id) => picked.has(id))) return visibleRowIds()
    return policyIds
  })
  usePrunePicks(policies.data ? policyIds : undefined)
  usePrunePicks(bindings.data ? bindingIds : undefined)

  const describe = (binding: Binding) => ({
    key: binding.id,
    label: `${TARGET_INFO[binding.target]?.label ?? binding.target} · ${bindingPolicy(binding)}`,
    hint:
      binding.target === 'notification_rule'
        ? (rules.data?.find((rule) => rule.id === binding.targetRef)?.name ?? binding.targetRef)
        : binding.targetRef,
  })

  return (
    <>
      <PoliciesBulkBar policies={policies.data ?? []} bindings={bindings.data} />
      <BindingsBulkBar bindings={bindings.data ?? []} describe={describe} />
    </>
  )
}
