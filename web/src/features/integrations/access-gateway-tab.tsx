import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { CopyField } from '@/features/admin/integration/parts'
import { apiFetch } from '@/lib/api'

type Gateway = { id: string; slug: string; name: string; upstream_origin: string; allowed_group_ids: string[]; require_mfa: boolean; enabled: boolean; header_user: string; header_email: string; header_name: string; header_groups: string }
const path = '/api/admin/access-gateway-apps'
const queryKey = ['admin', 'integrations', 'access-gateway'] as const
const appPath = (slug: string) => `${path}/${encodeURIComponent(slug)}`
export function AccessGatewayTab() {
  const client = useQueryClient()
  const query = useQuery({ queryKey, queryFn: () => apiFetch<{ apps: Gateway[] }>(path) })
  const [editing, setEditing] = useState<Gateway | 'new' | null>(null)
  const [deleting, setDeleting] = useState<Gateway | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey })
  const toggle = useMutation({ mutationFn: (app: Gateway) => apiFetch(`${appPath(app.slug)}/${app.enabled ? 'disable' : 'enable'}`, { method: 'POST' }), onSuccess: () => toast.success('게이트웨이 상태를 바꿨어요.'), onError: () => toast.error('상태를 바꾸지 못했어요.'), onSettled: refresh })
  const remove = useMutation({ mutationFn: (app: Gateway) => apiFetch(appPath(app.slug), { method: 'DELETE' }), onSuccess: () => { setDeleting(null); toast.success('게이트웨이를 삭제했어요.') }, onError: () => toast.error('먼저 비활성화한 뒤 삭제해 주세요.'), onSettled: refresh })
  return <section className="flex flex-col gap-4">
    <div className="flex flex-wrap justify-between gap-3"><div><h2 className="text-md font-semibold text-ink">액세스 게이트웨이</h2><p className="text-[13px] text-ink-2">Reverse Proxy와 ForwardAuth로 기존 앱의 접근을 보호해요.</p></div><Button size="sm" onClick={() => setEditing('new')}>앱 추가</Button></div>
    {query.isPending ? <p>불러오는 중이에요.</p> : query.error ? <p>목록을 불러오지 못했어요.</p> : query.data.apps.length === 0 ? <p>등록한 앱이 없어요.</p> : <div className="grid gap-4 lg:grid-cols-2">{query.data.apps.map(app => <Card key={app.id}><CardHeader><CardTitle>{app.name}</CardTitle><CardDescription>{app.upstream_origin}</CardDescription><CardAction><Badge variant={app.enabled ? 'success' : 'outline'}>{app.enabled ? '사용 중' : '꺼짐'}</Badge></CardAction></CardHeader><CardContent className="flex flex-col gap-3"><CopyField label="ForwardAuth 주소" value={`${window.location.origin}/api/gateway/forward-auth/${encodeURIComponent(app.slug)}`} /><CopyField label="Proxy 주소" value={`${window.location.origin}/api/gateway/proxy/${encodeURIComponent(app.slug)}/`} /><p className="text-sm">허용 그룹: {app.allowed_group_ids.join(', ') || '전체'} · MFA {app.require_mfa ? '필수' : '선택'}</p></CardContent><CardFooter className="gap-2"><Button size="sm" variant="outline" disabled={toggle.isPending} onClick={() => toggle.mutate(app)}>{app.enabled ? '비활성화' : '활성화'}</Button><Button size="sm" variant="ghost" onClick={() => setEditing(app)}>수정</Button><Button size="sm" variant="destructive-ghost" disabled={app.enabled} onClick={() => setDeleting(app)}>삭제</Button></CardFooter></Card>)}</div>}
    {editing && <GatewayDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
    <ConfirmDialog open={!!deleting} title="게이트웨이를 삭제할까요?" description="비활성화한 앱만 삭제할 수 있어요." confirmLabel="삭제" pending={remove.isPending} onCancel={() => setDeleting(null)} onConfirm={() => deleting && remove.mutate(deleting)} />
  </section>
}
function GatewayDialog({ existing, onClose, onSaved }: { existing?: Gateway; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [slug, setSlug] = useState(existing?.slug ?? '')
  const [upstream, setUpstream] = useState(existing?.upstream_origin ?? '')
  const [groups, setGroups] = useState(existing?.allowed_group_ids.join(', ') ?? '')
  const [mfa, setMfa] = useState(existing?.require_mfa ?? false)
  const [secret, setSecret] = useState('')
  const [headers, setHeaders] = useState([existing?.header_user ?? 'X-Remote-User', existing?.header_email ?? 'X-Remote-Email', existing?.header_name ?? 'X-Remote-Name', existing?.header_groups ?? 'X-Remote-Groups'])
  const save = useMutation({ mutationFn: () => apiFetch(existing ? appPath(existing.slug) : path, { method: existing ? 'PUT' : 'POST', body: JSON.stringify({ name, slug, upstream_origin: upstream, allowed_group_ids: [...new Set(groups.split(/[\s,]+/).filter(Boolean))], require_mfa: mfa, header_user: headers[0], header_email: headers[1], header_name: headers[2], header_groups: headers[3], ...(secret ? { secret } : {}) }) }), onSuccess: async () => { await onSaved(); onClose(); toast.success('게이트웨이를 저장했어요.') }, onError: () => toast.error('공개 HTTPS 주소와 입력한 설정을 확인해 주세요.') })
  function submit(event: FormEvent) { event.preventDefault(); save.mutate() }
  return <Dialog open onOpenChange={open => !open && !save.isPending && onClose()}><DialogContent><DialogHeader><DialogTitle>게이트웨이 {existing ? '수정' : '추가'}</DialogTitle><DialogDescription>업스트림과 인증 헤더, 접근 정책을 설정해요.</DialogDescription></DialogHeader><form onSubmit={submit} className="flex max-h-[70vh] flex-col gap-4 overflow-y-auto"><FieldGroup><Field><FieldLabel htmlFor="gw-name">이름</FieldLabel><Input id="gw-name" required value={name} onChange={e => setName(e.target.value)} /></Field><Field><FieldLabel htmlFor="gw-slug">식별자</FieldLabel><Input id="gw-slug" required readOnly={!!existing} pattern="[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?" value={slug} onChange={e => setSlug(e.target.value)} /></Field><Field><FieldLabel htmlFor="gw-origin">업스트림 HTTPS 주소</FieldLabel><Input id="gw-origin" type="url" required value={upstream} onChange={e => setUpstream(e.target.value)} placeholder="https://app.example.com" /><FieldDescription>경로 없이 공개 HTTPS 주소를 입력해요.</FieldDescription></Field><Field><FieldLabel htmlFor="gw-secret">공유 비밀키</FieldLabel><Input id="gw-secret" type="password" autoComplete="new-password" required={!existing} minLength={32} value={secret} onChange={e => setSecret(e.target.value)} /><FieldDescription>32자 이상 입력하고 업스트림에서도 같은 키를 사용해요. 주소를 바꾸면 새 키가 필요해요.</FieldDescription></Field><Field><FieldLabel htmlFor="gw-groups">허용 그룹 ID</FieldLabel><Input id="gw-groups" value={groups} onChange={e => setGroups(e.target.value)} /><FieldDescription>쉼표로 구분해요. 비워 두면 그룹을 제한하지 않아요.</FieldDescription></Field>{['사용자 ID 헤더', '이메일 헤더', '이름 헤더', '그룹 헤더'].map((label, i) => <Field key={label}><FieldLabel htmlFor={`gw-header-${i}`}>{label}</FieldLabel><Input id={`gw-header-${i}`} required pattern="X-[A-Za-z0-9-]{1,62}" value={headers[i]} onChange={e => setHeaders(current => current.map((value, index) => index === i ? e.target.value : value))} /></Field>)}<Field orientation="horizontal"><FieldContent><FieldLabel htmlFor="gw-mfa">MFA 필수</FieldLabel><FieldDescription>현재 세션에서 추가 인증을 마쳐야 해요.</FieldDescription></FieldContent><Switch id="gw-mfa" checked={mfa} onCheckedChange={setMfa} /></Field></FieldGroup><DialogFooter><Button type="button" variant="outline" onClick={onClose}>취소</Button><Button disabled={save.isPending}>저장</Button></DialogFooter></form></DialogContent></Dialog>
}
