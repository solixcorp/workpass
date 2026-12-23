import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlayIcon, PlusIcon, RefreshCwIcon, Trash2Icon, XIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'

type Group = { id: string; name: string }
type Condition = { field: string; operator: string; value: string | string[] }
type Rule = { id: string; name: string; conditions: Condition[]; matchMode: 'all' | 'any'; targetGroupIds: string[]; excludedUserIds: string[]; removeWhenUnmatched: boolean; enabled: boolean; lastEvaluatedAt: string | null }
const rulesKey = ['admin', 'group-rules'] as const
const groupsKey = ['admin', 'groups'] as const
const fieldOptions = [{ value: 'emailDomain', label: '이메일 도메인' }, { value: 'email', label: '이메일' }, { value: 'name', label: '이름' }, { value: 'attr:department', label: '사용자 속성(attr:department)' }]
const operatorLabels: Record<string, string> = { eq: '같음', neq: '다름', contains: '포함', startsWith: '시작', endsWith: '끝', in: '목록 포함' }

export function GroupRulesSection() {
  const client = useQueryClient()
  const [editing, setEditing] = useState<Rule | 'new' | null>(null)
  const rules = useQuery({ queryKey: rulesKey, queryFn: () => apiFetch<{ rules: Rule[] }>('/api/admin/group-rules') })
  const groups = useQuery({ queryKey: groupsKey, queryFn: () => apiFetch<{ groups: Group[] }>('/api/admin/directory-groups?limit=100') })
  const refresh = () => client.invalidateQueries({ queryKey: rulesKey })
  const reconcile = useMutation({
    mutationFn: () => apiFetch<{ added: number; removed: number }>('/api/admin/group-rules/reconcile', { method: 'POST' }),
    onSuccess: async (result) => { toast.success(`규칙을 적용했어요. 추가 ${result.added}명, 제거 ${result.removed}명`); await refresh() },
    onError: (cause: unknown) => toast.error(cause instanceof ApiError ? cause.message : '규칙을 적용하지 못했어요.'),
  })
  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiFetch(`/api/admin/group-rules/${id}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: refresh,
    onError: (cause: unknown) => toast.error(cause instanceof ApiError ? cause.message : '규칙 상태를 바꾸지 못했어요.'),
  })
  const remove = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/admin/group-rules/${id}`, { method: 'DELETE' }),
    onSuccess: async () => { toast.success('규칙을 삭제했어요.'); await refresh() },
    onError: (cause: unknown) => toast.error(cause instanceof ApiError ? cause.message : '규칙을 삭제하지 못했어요.'),
  })
  const groupNames = useMemo(() => new Map((groups.data?.groups ?? []).map((group) => [group.id, group.name])), [groups.data])

  return <Card>
    <CardHeader className="flex-row items-start justify-between gap-4">
      <div><CardTitle>자동 배정 규칙</CardTitle><CardDescription>사용자 정보와 속성에 따라 그룹 멤버를 자동으로 관리해요.</CardDescription></div>
      <div className="flex gap-2"><Button variant="outline" disabled={reconcile.isPending} onClick={() => reconcile.mutate()}><RefreshCwIcon data-icon="inline-start" />지금 전체 적용</Button><Button onClick={() => setEditing('new')}><PlusIcon data-icon="inline-start" />규칙 추가</Button></div>
    </CardHeader>
    <CardContent>
      {rules.isPending ? <p className="text-sm text-ink-2">규칙을 불러오고 있어요.</p> : rules.error ? <p className="text-sm text-danger">규칙을 불러오지 못했어요.</p> : (rules.data?.rules.length ?? 0) === 0 ? <p className="text-sm text-ink-2">아직 자동 배정 규칙이 없어요.</p> : <Table>
        <TableHeader><TableRow><TableHead>이름</TableHead><TableHead>조건</TableHead><TableHead>대상 그룹</TableHead><TableHead>상태</TableHead><TableHead className="w-36" /></TableRow></TableHeader>
        <TableBody>{rules.data!.rules.map((rule) => <TableRow key={rule.id}>
          <TableCell className="font-medium">{rule.name}</TableCell>
          <TableCell>{rule.conditions.map((condition) => `${fieldOptions.find((field) => field.value === condition.field)?.label ?? condition.field} ${operatorLabels[condition.operator] ?? condition.operator} ${Array.isArray(condition.value) ? condition.value.join(', ') : condition.value}`).join(rule.matchMode === 'all' ? ' 그리고 ' : ' 또는 ')}</TableCell>
          <TableCell>{rule.targetGroupIds.map((id) => groupNames.get(id) ?? id).join(', ')}</TableCell>
          <TableCell><div className="flex items-center gap-2"><Switch checked={rule.enabled} disabled={toggle.isPending} aria-label={`${rule.name} 활성화`} onCheckedChange={(enabled) => toggle.mutate({ id: rule.id, enabled })} />{rule.enabled ? '사용 중' : '중지'}</div></TableCell>
          <TableCell><div className="flex justify-end gap-1"><Button variant="outline" size="sm" onClick={() => setEditing(rule)}>편집</Button><ConfirmAction title="규칙을 삭제할까요?" description="중지된 규칙을 삭제해요." confirmLabel="삭제" onConfirm={() => remove.mutate(rule.id)}><Button variant="destructive-ghost" size="icon-sm" aria-label={`${rule.name} 삭제`} disabled={rule.enabled}><Trash2Icon /></Button></ConfirmAction></div></TableCell>
        </TableRow>)}</TableBody>
      </Table>}
    </CardContent>
    <RuleEditor key={typeof editing === 'object' && editing ? editing.id : String(editing)} rule={editing} groups={groups.data?.groups ?? []} onClose={() => setEditing(null)} onSaved={refresh} />
  </Card>
}

function RuleEditor({ rule, groups, onClose, onSaved }: { rule: Rule | 'new' | null; groups: Group[]; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const isNew = rule === 'new'
  const source = rule && rule !== 'new' ? rule : null
  const [name, setName] = useState(source?.name ?? '')
  const [conditions, setConditions] = useState<Array<{ field: string; operator: string; value: string }>>(() => source?.conditions.map((condition) => ({ field: condition.field, operator: condition.operator, value: Array.isArray(condition.value) ? condition.value.join(', ') : String(condition.value) })) ?? [{ field: 'emailDomain', operator: 'eq', value: '' }])
  const [matchMode, setMatchMode] = useState<'all' | 'any'>(source?.matchMode ?? 'all')
  const [targetGroupIds, setTargetGroupIds] = useState<string[]>(source?.targetGroupIds ?? [])
  const [removeWhenUnmatched, setRemoveWhenUnmatched] = useState(source?.removeWhenUnmatched ?? true)
  const [preview, setPreview] = useState<{ matchedCount: number } | null>(null)
  const client = useQueryClient()
  const draft = () => ({ name: name.trim(), conditions: conditions.map((condition) => ({ field: condition.field, operator: condition.operator, value: condition.operator === 'in' ? condition.value.split(',').map((item) => item.trim()).filter(Boolean) : condition.value })), matchMode, targetGroupIds, removeWhenUnmatched, enabled: source?.enabled ?? false })
  const previewMutation = useMutation({ mutationFn: () => apiFetch<{ matchedCount: number }>('/api/admin/group-rules/preview', { method: 'POST', body: JSON.stringify(draft()) }), onSuccess: setPreview, onError: () => toast.error('미리보기를 불러오지 못했어요.') })
  const save = useMutation({ mutationFn: () => apiFetch(`/api/admin/group-rules${source ? `/${source.id}` : ''}`, { method: source ? 'PUT' : 'POST', body: JSON.stringify(draft()) }), onSuccess: async () => { toast.success('규칙을 저장했어요.'); onClose(); await onSaved(); await client.invalidateQueries({ queryKey: rulesKey }) }, onError: (cause: unknown) => toast.error(cause instanceof ApiError ? cause.message : '규칙을 저장하지 못했어요.') })
  return <Dialog open={rule !== null} onOpenChange={(open) => !open && onClose()}><DialogContent className="sm:max-w-xl"><DialogHeader><DialogTitle>{isNew ? '자동 배정 규칙 추가' : '자동 배정 규칙 편집'}</DialogTitle><DialogDescription>조건에 맞는 사용자를 선택한 그룹에 추가해요.</DialogDescription></DialogHeader>
    <div className="flex flex-col gap-4">
      <label className="grid gap-2 text-sm">규칙 이름<Input value={name} onChange={(event) => setName(event.target.value)} maxLength={128} /></label>
      <div className="grid gap-2">
        {conditions.map((condition, index) => <div key={index} className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_1.2fr_auto]">
          <Select value={fieldOptions.some((item) => item.value === condition.field) ? condition.field : 'custom'} onValueChange={(next) => setConditions((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, field: next === 'custom' ? (item.field.startsWith('attr:') ? item.field : 'attr:') : next ?? item.field } : item))}><SelectTrigger aria-label={`조건 ${index + 1} 필드`}><SelectValue /></SelectTrigger><SelectContent>{fieldOptions.map((item) => <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>)}<SelectItem value="custom">사용자 속성 직접 입력</SelectItem></SelectContent></Select>
          {condition.field.startsWith('attr:') && !fieldOptions.some((item) => item.value === condition.field) ? <Input aria-label="사용자 속성 키" placeholder="속성 키" value={condition.field.slice(5)} onChange={(event) => setConditions((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, field: `attr:${event.target.value}` } : item))} /> : null}
          <Select value={condition.operator} onValueChange={(next) => setConditions((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, operator: next ?? item.operator } : item))}><SelectTrigger aria-label={`조건 ${index + 1} 연산자`}><SelectValue /></SelectTrigger><SelectContent>{Object.entries(operatorLabels).map(([key, label]) => <SelectItem key={key} value={key}>{label}</SelectItem>)}</SelectContent></Select>
          <Input aria-label={`조건 ${index + 1} 값`} placeholder={condition.operator === 'in' ? '값을 쉼표로 구분해요' : '조건 값'} value={condition.value} onChange={(event) => setConditions((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, value: event.target.value } : item))} />
          {conditions.length > 1 ? <Button type="button" variant="ghost" size="icon-sm" aria-label={`조건 ${index + 1} 삭제`} onClick={() => setConditions((current) => current.filter((_, itemIndex) => itemIndex !== index))}><XIcon /></Button> : null}
        </div>)}
        <Button type="button" variant="outline" size="sm" className="self-start" disabled={conditions.length >= 20} onClick={() => setConditions((current) => [...current, { field: 'emailDomain', operator: 'eq', value: '' }])}><PlusIcon data-icon="inline-start" />조건 추가</Button>
      </div>
      <Select value={matchMode} onValueChange={(next) => setMatchMode((next as 'all' | 'any') ?? 'all')}><SelectTrigger aria-label="조건 연결"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">모든 조건 일치</SelectItem><SelectItem value="any">하나 이상 일치</SelectItem></SelectContent></Select>
      <div className="grid gap-2"><span className="text-sm font-medium">대상 그룹</span><div className="grid max-h-36 gap-2 overflow-auto rounded-md border p-3 sm:grid-cols-2">{groups.map((group) => <label key={group.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={targetGroupIds.includes(group.id)} onChange={(event) => setTargetGroupIds((current) => event.target.checked ? [...current, group.id] : current.filter((id) => id !== group.id))} />{group.name}</label>)}</div></div>
      <label className="flex items-center justify-between gap-3 text-sm">조건에 맞지 않으면 규칙이 추가한 멤버를 제거해요<Switch checked={removeWhenUnmatched} onCheckedChange={setRemoveWhenUnmatched} /></label>
      <div className="flex items-center gap-3"><Button type="button" variant="outline" disabled={previewMutation.isPending || conditions.some((condition) => !condition.value.trim() || condition.field === 'attr:')} onClick={() => previewMutation.mutate()}><PlayIcon data-icon="inline-start" />미리보기</Button>{preview ? <span className="text-sm text-ink-2">일치하는 사용자가 {preview.matchedCount}명이에요.</span> : null}</div>
    </div>
    <DialogFooter><Button variant="outline" onClick={onClose}>취소</Button><Button disabled={save.isPending || !name.trim() || !targetGroupIds.length || conditions.some((condition) => !condition.value.trim() || condition.field === 'attr:')} onClick={() => save.mutate()}>저장</Button></DialogFooter>
  </DialogContent></Dialog>
}
