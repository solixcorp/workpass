import { useMutation, useQueryClient } from '@tanstack/react-query'
import { PencilIcon, Trash2Icon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import { DisclosureSummary } from '@/components/disclosure-summary'
import { ConfirmAction } from '@/components/confirm-dialog'
import { PickAllHead, PickRow } from '@/components/pick'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import type { Binding, NotificationRule } from '@/lib/policies'
import { BindingEditDialog } from './policy-binding-edit-dialog'
import { bindingsKey } from './policy-data'
import { bindingPolicy, placeText, type AppRow } from './policy-logic'

/** Every connection with its order and how it reads a result. Most people never need it. */
export function AdvancedBindings({ bindings, rules, apps }: { bindings: readonly Binding[]; rules: readonly NotificationRule[] | undefined; apps: readonly AppRow[] }) {
  const queryClient = useQueryClient()
  const ids = useMemo(() => bindings.map((binding) => binding.id), [bindings])
  const [editing, setEditing] = useState<Binding | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: bindingsKey })

  const toggle = useMutation({
    mutationFn: ({ binding, enabled }: { binding: Binding; enabled: boolean }) =>
      apiFetch(`/api/admin/policy-bindings/${binding.id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
    onError: (cause: unknown) => toast.error(koreanText(cause, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })

  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/policy-bindings/${id}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('적용을 해제했어요.'),
    onError: (cause: unknown) => toast.error(koreanText(cause, '해제하지 못했어요.')),
    onSettled: refresh,
  })

  return (
    <details className="group">
      <DisclosureSummary className="py-2 text-sm text-ink-2">
        적용 순서와 세부 설정 <span className="text-ink-3">{bindings.length}건</span>
      </DisclosureSummary>
      <div className="flex flex-col gap-2 pt-1">
        <p className="text-[13px] text-ink-2">같은 곳에 여러 개면 순서가 작은 것부터 검사해요.</p>
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={ids} label="적용 모두 선택" />
              <TableHead>적용한 곳</TableHead>
              <TableHead className="max-md:hidden">정책</TableHead>
              <TableHead className="max-md:hidden">순서</TableHead>
              <TableHead className="max-md:hidden">검사 방식</TableHead>
              <TableHead className="bg-background md:sticky md:right-0">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {bindings.map((binding) => {
              const place = placeText(binding, { rules, apps })
              return (
                <PickRow key={binding.id} id={binding.id} label={`${place} ${bindingPolicy(binding)}`}>
                  <TableCell className="max-w-72 whitespace-normal wrap-anywhere">
                    {place}
                    <span className="block text-xs text-ink-2 md:hidden">
                      {bindingPolicy(binding)} · 순서 {binding.orderIndex}
                    </span>
                  </TableCell>
                  <TableCell className="max-md:hidden">{bindingPolicy(binding)}</TableCell>
                  <TableCell className="tabular-nums max-md:hidden">{binding.orderIndex}</TableCell>
                  <TableCell className="whitespace-nowrap text-ink-2 max-md:hidden">
                    {[binding.mode === 'any' ? '하나만 맞아도 통과' : null, binding.negate ? '결과 뒤집기' : null, `오류 나면 ${binding.failureResult === 'pass' ? '통과' : '차단'}`]
                      .filter(Boolean)
                      .join(' · ')}
                  </TableCell>
                  <TableCell className="bg-background whitespace-nowrap md:sticky md:right-0">
                    <div className="flex items-center justify-end gap-2">
                      <Switch
                        aria-label={`${place} ${bindingPolicy(binding)} 사용`}
                        checked={toggle.isPending && toggle.variables.binding.id === binding.id ? toggle.variables.enabled : binding.enabled}
                        disabled={toggle.isPending}
                        onCheckedChange={(enabled) => toggle.mutate({ binding, enabled })}
                      />
                      <Button variant="ghost" size="icon-sm" className="max-md:size-10" aria-label={`${place} ${bindingPolicy(binding)} 설정 수정`} onClick={() => setEditing(binding)}>
                        <PencilIcon />
                      </Button>
                      <ConfirmAction title="적용을 해제할까요?" description="이 정책은 여기서 더 이상 검사하지 않아요." confirmLabel="해제" onConfirm={() => remove.mutate(binding.id)}>
                        <Button variant="ghost" size="icon-sm" className="max-md:size-10" aria-label={`${place} ${bindingPolicy(binding)} 해제`}>
                          <Trash2Icon />
                        </Button>
                      </ConfirmAction>
                    </div>
                  </TableCell>
                </PickRow>
              )
            })}
          </TableBody>
        </Table>
      </div>
      <BindingEditDialog binding={editing} onClose={() => setEditing(null)} />
    </details>
  )
}
