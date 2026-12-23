import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { apiFetch } from '@/lib/api'

type Provider = 'splunk_hec' | 'datadog' | 'sentinel' | 'https_jsonl'
type Stream = { id: string; slug: string; name: string; provider: Provider; endpoint_url: string; workspace_id: string | null; event_types_json: string; cursor_occurred_at: string | null; cursor_event_id: string | null; delivered_count: number; failed_count: number; last_delivered_at: string | null; last_error: string | null; enabled: boolean; eventTypes: string[] }
const path = '/api/admin/siem-streams'
const key = ['admin', 'integrations', 'siem-streams'] as const
const providerNames: Record<Provider, string> = { splunk_hec: 'Splunk HEC', datadog: 'Datadog', sentinel: 'Microsoft Sentinel', https_jsonl: 'HTTPS JSONL' }
const streamPath = (slug: string) => `${path}/${encodeURIComponent(slug)}`

export function SiemStreamsTab() {
  const client = useQueryClient()
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ streams: Stream[] }>(path) })
  const [editing, setEditing] = useState<Stream | 'new' | null>(null)
  const [deleting, setDeleting] = useState<Stream | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey: key })
  const action = useMutation({
    mutationFn: ({ slug, action }: { slug: string; action: 'enable' | 'disable' | 'test' | 'flush' }) => apiFetch(`${streamPath(slug)}/${action}`, { method: 'POST' }),
    onSuccess: async (_value, vars) => { toast.success(vars.action === 'test' ? '테스트 이벤트를 보냈어요.' : vars.action === 'flush' ? '로그 전송을 실행했어요.' : `스트림을 ${vars.action === 'enable' ? '활성화' : '비활성화'}했어요.`); await refresh() },
    onError: () => toast.error('SIEM 스트림 작업을 완료하지 못했어요.'),
  })
  const remove = useMutation({
    mutationFn: (slug: string) => apiFetch(streamPath(slug), { method: 'DELETE' }),
    onSuccess: async () => { setDeleting(null); toast.success('SIEM 스트림을 삭제했어요.'); await refresh() },
    onError: () => toast.error('먼저 비활성화한 뒤 SIEM 스트림을 삭제할 수 있어요.'),
  })
  return <section className="flex flex-col gap-4">
    <div className="flex flex-wrap items-start justify-between gap-3"><div className="flex max-w-2xl flex-col gap-1"><h2 className="text-md font-semibold text-ink">실시간 SIEM 로그 스트림</h2><p className="text-[13px] text-ink-2">감사 로그를 Splunk HEC, Datadog, Microsoft Sentinel 또는 HTTPS JSONL 수신기로 보내요.</p></div><Button size="sm" onClick={() => setEditing('new')}><PlusIcon data-icon="inline-start" />스트림 추가</Button></div>
    {query.isPending ? <Card><CardContent className="py-8 text-sm text-ink-3">스트림을 불러오고 있어요.</CardContent></Card> : query.error ? <Card><CardContent className="py-8 text-sm text-danger">SIEM 스트림을 불러오지 못했어요.</CardContent></Card> : query.data.streams.length === 0 ? <Card><CardContent className="py-8 text-sm text-ink-3">등록한 SIEM 스트림이 없어요.</CardContent></Card> : <div className="grid gap-4 lg:grid-cols-2">{query.data.streams.map((stream) => <Card key={stream.id} className="min-w-0"><CardHeader><CardTitle className="break-words">{stream.name}</CardTitle><CardDescription className="break-all font-mono">{stream.slug}</CardDescription><CardAction className="flex gap-1"><Badge variant="secondary">{providerNames[stream.provider]}</Badge><Badge variant={stream.enabled ? 'success' : 'outline'}>{stream.enabled ? '사용 중' : '꺼짐'}</Badge></CardAction></CardHeader><CardContent><dl className="grid gap-3 text-[13px]"><div><dt className="text-xs text-ink-3">수신 주소</dt><dd className="break-all font-mono">{stream.endpoint_url}</dd></div><div className="flex flex-wrap gap-x-5 gap-y-2"><div><dt className="text-xs text-ink-3">전송 성공</dt><dd>{stream.delivered_count}</dd></div><div><dt className="text-xs text-ink-3">전송 실패</dt><dd>{stream.failed_count}</dd></div></div><div><dt className="text-xs text-ink-3">커서</dt><dd className="break-all">{stream.cursor_occurred_at ? `${stream.cursor_occurred_at} · ${stream.cursor_event_id}` : '아직 전송한 로그가 없어요.'}</dd></div>{stream.last_error && <div><dt className="text-xs text-ink-3">최근 오류</dt><dd className="break-words text-danger">{stream.last_error}</dd></div>}</dl></CardContent><CardFooter className="flex flex-wrap gap-2"><Button size="sm" variant="outline" disabled={action.isPending} onClick={() => action.mutate({ slug: stream.slug, action: stream.enabled ? 'disable' : 'enable' })}>{stream.enabled ? '비활성화' : '활성화'}</Button><Button size="sm" variant="outline" disabled={action.isPending} onClick={() => action.mutate({ slug: stream.slug, action: 'test' })}>연결 테스트</Button><Button size="sm" variant="outline" disabled={!stream.enabled || action.isPending} onClick={() => action.mutate({ slug: stream.slug, action: 'flush' })}>지금 전송</Button><Button size="sm" variant="ghost" onClick={() => setEditing(stream)}>수정</Button><Button size="sm" variant="destructive-ghost" disabled={stream.enabled} onClick={() => setDeleting(stream)}>삭제</Button></CardFooter></Card>)}</div>}
    {editing && <StreamDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
    <ConfirmDialog open={!!deleting} title="SIEM 스트림을 삭제할까요?" description="비활성화된 스트림만 삭제할 수 있어요. 저장된 수신기 비밀키도 함께 삭제돼요." details={deleting ? [{ label: '이름', value: deleting.name }, { label: '식별자', value: deleting.slug }] : undefined} confirmLabel="삭제" pending={remove.isPending} onCancel={() => setDeleting(null)} onConfirm={() => deleting && remove.mutate(deleting.slug)} />
  </section>
}

function StreamDialog({ existing, onClose, onSaved }: { existing?: Stream; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [slug, setSlug] = useState(existing?.slug ?? '')
  const [provider, setProvider] = useState<Provider>(existing?.provider ?? 'splunk_hec')
  const [endpointUrl, setEndpointUrl] = useState(existing?.endpoint_url ?? '')
  const [workspaceId, setWorkspaceId] = useState(existing?.workspace_id ?? '')
  const [secret, setSecret] = useState('')
  const [eventTypes, setEventTypes] = useState(existing?.eventTypes.join(', ') ?? '')
  const [enabled, setEnabled] = useState(existing?.enabled ?? false)
  const [failure, setFailure] = useState('')
  const save = useMutation({
    mutationFn: () => apiFetch<{ stream: Stream }>(existing ? streamPath(existing.slug) : path, { method: existing ? 'PUT' : 'POST', body: JSON.stringify({ slug, name: name.trim(), provider, endpointUrl: endpointUrl.trim(), workspaceId: workspaceId.trim() || undefined, secret: secret || undefined, eventTypes: eventTypes.split(/[\s,]+/).filter(Boolean), enabled }) }),
    onSuccess: async () => { toast.success('SIEM 스트림을 저장했어요.'); await onSaved(); onClose() },
    onError: () => setFailure('입력값과 수신기의 공개 HTTPS 주소를 확인해 주세요. 주소 출처가 바뀌면 비밀키를 다시 입력해야 해요.'),
  })
  function submit(event: FormEvent) { event.preventDefault(); setFailure(''); if (!name.trim() || !endpointUrl.trim() || (!existing && !secret.trim())) return setFailure('이름, HTTPS 주소와 비밀키를 입력해 주세요.'); if (!existing && !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug)) return setFailure('식별자는 영문 소문자나 숫자로 시작하고 끝나야 해요.'); if (provider === 'sentinel' && !workspaceId.trim()) return setFailure('Sentinel 워크스페이스 ID를 입력해 주세요.'); save.mutate() }
  return <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}><DialogContent><DialogHeader><DialogTitle>SIEM 스트림 {existing ? '수정' : '추가'}</DialogTitle><DialogDescription>공개 HTTPS 수신기와 인증 정보를 설정해요. 비밀키는 저장 후 다시 표시하지 않아요.</DialogDescription></DialogHeader><form className="flex min-w-0 flex-col gap-4" onSubmit={submit}><label className="grid gap-1 text-sm">이름<Input required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} /></label>{!existing && <label className="grid gap-1 text-sm">식별자<Input required maxLength={64} value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="security-events" /></label>}<label className="grid gap-1 text-sm">수신기<Select value={provider} onValueChange={(value) => setProvider(value as Provider)}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent><SelectGroup>{Object.entries(providerNames).map(([value, label]) => <SelectItem key={value} value={value}>{label}</SelectItem>)}</SelectGroup></SelectContent></Select></label><label className="grid gap-1 text-sm">HTTPS 주소<Input required type="url" value={endpointUrl} onChange={(e) => setEndpointUrl(e.target.value)} placeholder="https://logs.example.com/ingest" /></label>{provider === 'sentinel' && <label className="grid gap-1 text-sm">워크스페이스 ID<Input required value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)} /></label>}<label className="grid gap-1 text-sm">{provider === 'splunk_hec' ? 'HEC 토큰' : provider === 'datadog' ? 'API 키' : provider === 'sentinel' ? '공유 키 (Base64)' : 'Bearer 비밀키'}<Input type="password" autoComplete="new-password" required={!existing} value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={existing ? '바꾸려면 새 값을 입력해요' : undefined} /></label><label className="grid gap-1 text-sm">전송할 이벤트 종류<Textarea rows={3} value={eventTypes} onChange={(e) => setEventTypes(e.target.value)} placeholder="비우면 모든 감사 로그를 보내요." /></label><label className="flex items-center justify-between gap-3 text-sm">저장 후 활성화<Switch checked={enabled} onCheckedChange={setEnabled} /></label>{failure && <p className="text-sm text-danger">{failure}</p>}<DialogFooter><Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>취소</Button><Button type="submit" disabled={save.isPending}>저장</Button></DialogFooter></form></DialogContent></Dialog>
}
