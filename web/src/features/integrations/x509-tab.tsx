import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { apiFetch } from '@/lib/api'

type Anchor = { id: string; name: string; subjectDn: string; fingerprintSha256: string; certificatePem: string; allowedEmailDomains: string[]; revokedSerials: string[]; enabled: boolean }
const path = '/api/admin/x509-trust-anchors'
const key = ['admin', 'integrations', 'x509'] as const
const split = (s: string) => [...new Set(s.split(/[\s,]+/).filter(Boolean))]
export function X509Tab() {
  const client = useQueryClient()
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ anchors: Anchor[] }>(path) })
  const [editing, setEditing] = useState<Anchor | 'new' | null>(null)
  const [deleting, setDeleting] = useState<Anchor | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey: key })
  const action = useMutation({ mutationFn: ({ anchor, operation }: { anchor: Anchor; operation: 'enable' | 'disable' | 'delete' }) => apiFetch(`${path}/${encodeURIComponent(anchor.id)}${operation === 'delete' ? '' : `/${operation}`}`, { method: operation === 'delete' ? 'DELETE' : 'POST' }), onSuccess: () => { setDeleting(null); toast.success('인증서 설정을 변경했어요.') }, onError: () => toast.error('인증서 설정을 변경하지 못했어요.'), onSettled: refresh })
  return <section className="flex flex-col gap-4">
    <div className="flex justify-between gap-3"><div><h2 className="text-md font-semibold">스마트 카드 로그인</h2><p className="text-sm text-ink-2">신뢰하는 인증 기관과 로그인 정책을 관리해요.</p></div><Button size="sm" onClick={() => setEditing('new')}>인증 기관 추가</Button></div>
    <CopyField label="스마트 카드 로그인 주소" value={`${window.location.origin}/auth/x509/start`} />
    {query.isPending ? <p>불러오고 있어요.</p> : query.error ? <p>인증 기관을 불러오지 못했어요.</p> : query.data.anchors.length === 0 ? <p>등록한 인증 기관이 없어요.</p> : <div className="grid gap-4 lg:grid-cols-2">{query.data.anchors.map(anchor => <Card key={anchor.id}><CardHeader><CardTitle>{anchor.name}</CardTitle><CardDescription className="break-all">{anchor.subjectDn}</CardDescription><Badge variant={anchor.enabled ? 'success' : 'outline'}>{anchor.enabled ? '사용 중' : '꺼짐'}</Badge></CardHeader><CardContent className="space-y-2"><p className="break-all text-sm">지문: {anchor.fingerprintSha256}</p><p className="text-sm">허용 도메인: {anchor.allowedEmailDomains.join(', ') || '제한 없음'}</p><p className="text-sm">폐기된 일련번호: {anchor.revokedSerials.length}개</p></CardContent><CardFooter className="gap-2"><Switch aria-label={`${anchor.name} 활성화`} checked={anchor.enabled} disabled={action.isPending} onCheckedChange={checked => action.mutate({anchor,operation:checked ? 'enable' : 'disable'})} /><Button size="sm" variant="ghost" onClick={() => setEditing(anchor)}>수정</Button><Button size="sm" variant="destructive-ghost" disabled={anchor.enabled || action.isPending} onClick={() => setDeleting(anchor)}>삭제</Button></CardFooter></Card>)}</div>}
    {editing && <AnchorDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
    <ConfirmDialog open={!!deleting} title="인증 기관을 삭제할까요?" description="비활성화한 인증 기관과 연결된 사용자 정보를 삭제해요." confirmLabel="삭제" pending={action.isPending} onCancel={() => setDeleting(null)} onConfirm={() => deleting && action.mutate({anchor:deleting,operation:'delete'})} />
  </section>
}
function AnchorDialog({ existing, onClose, onSaved }: { existing?: Anchor; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [pem, setPem] = useState(existing?.certificatePem ?? '')
  const [domains, setDomains] = useState(existing?.allowedEmailDomains.join('\n') ?? '')
  const [revoked, setRevoked] = useState(existing?.revokedSerials.join('\n') ?? '')
  const [enabled, setEnabled] = useState(false)
  const save = useMutation({ mutationFn: () => apiFetch(existing ? `${path}/${encodeURIComponent(existing.id)}` : path, { method: existing ? 'PUT' : 'POST', body: JSON.stringify({name,certificatePem:pem,allowedEmailDomains:split(domains),revokedSerials:split(revoked),enabled}) }), onSuccess: async () => { await onSaved(); toast.success('인증 기관을 저장했어요.'); onClose() }, onError: () => toast.error('인증서와 입력값을 확인해 주세요.') })
  const submit = (event: FormEvent) => { event.preventDefault(); save.mutate() }
  return <Dialog open onOpenChange={open => !open && !save.isPending && onClose()}><DialogContent><DialogHeader><DialogTitle>인증 기관 {existing ? '수정' : '추가'}</DialogTitle><DialogDescription>CA 인증서와 허용할 사용자 범위를 설정해요.</DialogDescription></DialogHeader><form onSubmit={submit} className="flex flex-col gap-4"><label className="space-y-1 text-sm">이름<Input required value={name} onChange={event => setName(event.target.value)} /></label><label className="space-y-1 text-sm">CA 인증서 (PEM)<Textarea required readOnly={!!existing} rows={5} value={pem} onChange={event => setPem(event.target.value)} /></label><label className="space-y-1 text-sm">허용 이메일 도메인<Textarea rows={2} value={domains} onChange={event => setDomains(event.target.value)} placeholder="example.com" /><span className="text-ink-2">비워 두면 도메인을 제한하지 않아요.</span></label><label className="space-y-1 text-sm">폐기된 인증서 일련번호<Textarea rows={3} value={revoked} onChange={event => setRevoked(event.target.value)} placeholder="16진수 일련번호를 줄마다 입력해요" /></label>{!existing && <label className="flex items-center gap-2 text-sm"><Switch checked={enabled} onCheckedChange={setEnabled} />인증 기관을 활성화해요</label>}<DialogFooter><Button type="button" variant="outline" onClick={onClose}>취소</Button><Button type="submit" disabled={save.isPending}>저장</Button></DialogFooter></form></DialogContent></Dialog>
}
