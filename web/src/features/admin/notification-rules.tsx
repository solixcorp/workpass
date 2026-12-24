import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { MailIcon, PlusIcon, Trash2Icon, WebhookIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ROW_BUTTON, RowMenu, Rows } from '@/features/security/row'
import { ApiError, apiFetch } from '@/lib/api'
import { koreanText, nameProblem } from '@/lib/governance'
import type { Binding, NotificationRule, Policy, Transport } from '@/lib/policies'
import { bindingsKey, rulesKey, rulesOf } from './policy-data'
import { destinations, freeName, summary } from './policy-logic'

export function useNotificationRules(enabled = true) {
  return useQuery({
    queryKey: rulesKey,
    enabled,
    queryFn: async () => (await apiFetch<{ rules: NotificationRule[] }>('/api/admin/notification-rules')).rules,
  })
}

/** What a notice is sent for, as one line; null when nothing is chosen, so nothing is ever sent. */
function sentFor(rule: NotificationRule, bindings: readonly Binding[], policies: readonly Policy[]) {
  const conditions = rulesOf(bindings, rule.id)
    .filter((binding) => binding.enabled)
    .sort((a, b) => a.orderIndex - b.orderIndex)
  if (!conditions.length) return null
  const words = conditions.map((binding) => {
    const policy = policies.find((entry) => entry.id === binding.policyId)
    if (!policy) return binding.bindGroupId ? '그룹 조건' : binding.bindUserId ? '사용자 조건' : '조건'
    return `${summary(policy)}${policy.enabled ? '' : ' (꺼 둠)'}`
  })
  return words.join(conditions[0]!.mode === 'any' ? ' / ' : ' 그리고 ')
}

/** Who is told when something happens, and about what. */
export function NotificationRules({ bindings, policies, onPick }: { bindings: readonly Binding[]; policies: readonly Policy[]; onPick: (rule: string) => void }) {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useNotificationRules()
  const [adding, setAdding] = useState(false)
  const [doomed, setDoomed] = useState<NotificationRule | null>(null)

  const remove = useMutation({
    mutationFn: async (rule: NotificationRule) => {
      // The server keeps the connections of a deleted notice, which would keep their policies from being deleted.
      for (const binding of rulesOf(bindings, rule.id)) await apiFetch(`/api/admin/policy-bindings/${binding.id}`, { method: 'DELETE' })
      await apiFetch(`/api/admin/notification-rules/${rule.id}`, { method: 'DELETE' })
    },
    onSuccess: () => {
      setDoomed(null)
      toast.success('알림을 삭제했어요.')
    },
    onError: (cause: unknown) => {
      setDoomed(null)
      toast.error(koreanText(cause, '삭제하지 못했어요.'))
    },
    onSettled: () => Promise.all([rulesKey, bindingsKey].map((queryKey) => queryClient.invalidateQueries({ queryKey }))),
  })

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
        <div className="flex flex-col gap-0.5">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">알림</h2>
          <p className="text-[13px] text-ink-2">중요한 일이 생기면 이메일이나 웹훅으로 알려요.</p>
        </div>
        <Button variant="outline" size="sm" className={ROW_BUTTON} onClick={() => setAdding(true)}>
          <PlusIcon data-icon="inline-start" />받는 곳 추가
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>알림을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-16 rounded-lg" />
      ) : data.length === 0 ? (
        <p className="rounded-lg border px-4 py-3 text-[13px] text-ink-2">알림을 받는 곳이 아직 없어요.</p>
      ) : (
        <Rows>
          {data.map((rule) => {
            const about = sentFor(rule, bindings, policies)
            const Icon = rule.transports[0]?.kind === 'email' ? MailIcon : WebhookIcon
            const to = destinations(rule.transports)
            return (
              <li key={rule.id} className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3">
                <Icon aria-hidden="true" className="size-4 shrink-0 text-ink-2" />
                <span className="flex min-w-0 flex-1 basis-52 flex-col">
                  <span className="text-sm font-medium wrap-anywhere text-ink">{to}</span>
                  {about ? (
                    <span className="text-[13px] break-keep text-ink-2">{about}</span>
                  ) : (
                    <span className="text-[13px] break-keep text-warn-text">알릴 일이 없어서 아무것도 보내지 않아요</span>
                  )}
                </span>
                <div className="ml-auto flex shrink-0 items-center gap-1">
                  {about ? null : (
                    <Button variant="outline" size="sm" className={ROW_BUTTON} onClick={() => onPick(rule.id)}>
                      알릴 일 고르기
                    </Button>
                  )}
                  <RowMenu label={to}>
                    <DropdownMenuItem onSelect={() => onPick(rule.id)}>알릴 일 추가</DropdownMenuItem>
                    <DropdownMenuItem onSelect={() => void navigator.clipboard.writeText(rule.id).then(() => toast.success('ID를 복사했어요.'))}>ID 복사 ({rule.name})</DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem variant="destructive" onSelect={() => setDoomed(rule)}>
                      삭제
                    </DropdownMenuItem>
                  </RowMenu>
                </div>
              </li>
            )
          })}
        </Rows>
      )}
      <CreateDialog open={adding} onOpenChange={setAdding} taken={data?.map((rule) => rule.name) ?? []} onCreated={onPick} />
      <ConfirmDialog
        open={doomed !== null}
        title="이 알림을 삭제할까요?"
        description="이 주소로는 더 이상 알림이 가지 않아요."
        details={doomed ? [{ label: '받는 곳', value: destinations(doomed.transports) }] : []}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => doomed && remove.mutate(doomed)}
        onCancel={() => setDoomed(null)}
      />
    </section>
  )
}

type Row = { kind: 'webhook' | 'email'; value: string }

function CreateDialog({
  open,
  onOpenChange,
  taken,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  taken: string[]
  onCreated: (rule: string) => void
}) {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [rows, setRows] = useState<Row[]>([{ kind: 'email', value: '' }])
  const [failure, setFailure] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: (transports: Transport[]) =>
      apiFetch<{ rule: { id: string } }>('/api/admin/notification-rules', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim() || freeName('security-alerts', taken), transports }),
      }),
    onSuccess: async ({ rule }) => {
      setName('')
      setRows([{ kind: 'email', value: '' }])
      setFailure(null)
      toast.success('받는 곳을 추가했어요.')
      onOpenChange(false)
      await queryClient.invalidateQueries({ queryKey: rulesKey })
      // A notice sends nothing until it is told what about: that is asked next.
      onCreated(rule.id)
    },
    onError: (cause: unknown) => {
      if (cause instanceof ApiError && cause.status === 409) setFailure('같은 이름의 알림이 이미 있어요.')
      else setFailure(koreanText(cause, '만들지 못했어요. 이름과 주소를 확인해 주세요.'))
    },
  })

  function update(index: number, patch: Partial<Row>) {
    setRows((current) => current.map((row, i) => (i === index ? { ...row, ...patch } : row)))
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const wrongName = name.trim() ? nameProblem(name) : null
    setFailure(wrongName)
    if (wrongName) return
    const transports: Transport[] = []
    for (const row of rows) {
      const value = row.value.trim()
      if (row.kind === 'webhook') {
        if (!/^https:\/\/\S+$/.test(value)) {
          setFailure('웹훅 주소는 https://로 시작해야 해요.')
          return
        }
        transports.push({ kind: 'webhook', url: value })
      } else {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
          setFailure('이메일 주소 형식이 맞지 않아요.')
          return
        }
        transports.push({ kind: 'email', to: value })
      }
    }
    create.mutate(transports)
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !create.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>알림 받는 곳 추가</DialogTitle>
          <DialogDescription>추가한 다음 어떤 일을 알릴지 골라요.</DialogDescription>
        </DialogHeader>
        <form id="notification-rule" onSubmit={submit} noValidate>
          <FieldGroup>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel>받는 곳</FieldLabel>
              <div className="flex flex-col gap-2">
                {rows.map((row, index) => (
                  <div key={index} className="flex items-center gap-2">
                    <Select value={row.kind} onValueChange={(kind) => update(index, { kind: kind as Row['kind'], value: '' })}>
                      <SelectTrigger className="w-28 shrink-0" aria-label={`받는 곳 ${index + 1} 종류`}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="email">이메일</SelectItem>
                          <SelectItem value="webhook">웹훅</SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <Input
                      aria-label={`받는 곳 ${index + 1} 주소`}
                      autoComplete="off"
                      spellCheck={false}
                      placeholder={row.kind === 'email' ? 'security@example.com' : 'https://hooks.example.com/…'}
                      className="min-w-0 flex-1"
                      value={row.value}
                      onChange={(event) => update(index, { value: event.target.value })}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`받는 곳 ${index + 1} 삭제`}
                      disabled={rows.length === 1}
                      onClick={() => setRows((current) => current.filter((_, i) => i !== index))}
                    >
                      <Trash2Icon />
                    </Button>
                  </div>
                ))}
              </div>
              <div>
                <Button type="button" variant="outline" size="sm" disabled={rows.length >= 10} onClick={() => setRows((current) => [...current, { kind: 'email', value: '' }])}>
                  <PlusIcon data-icon="inline-start" />주소 더 추가
                </Button>
              </div>
              {failure ? <FieldError>{failure}</FieldError> : null}
            </Field>
            <Field>
              <FieldLabel htmlFor="notification-name">이름 (선택)</FieldLabel>
              <Input id="notification-name" autoComplete="off" spellCheck={false} maxLength={64} value={name} onChange={(event) => setName(event.target.value)} />
              <FieldDescription>영문, 숫자, 점, 밑줄, 하이픈. 비워 두면 알아서 붙여요.</FieldDescription>
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>
            취소
          </Button>
          <Button type="submit" form="notification-rule" disabled={create.isPending || rows.every((row) => !row.value.trim())}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            추가
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
