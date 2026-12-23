import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { apiFetch } from '@/lib/api'

type DirectoryConnector = { id: string; slug: string; name: string; kind: 'active_directory' | 'openldap'; allowed_domains: string; sync_groups: number; enabled: number }
type RadiusClient = { id: string; name: string; nas_identifier: string; allowedIps: string[]; allowedGroupIds: string[]; requireOtp: boolean; enabled: boolean }
const directoryPath = '/api/admin/directory-connectors'
const radiusPath = '/api/admin/radius-clients'
const list = (value: string) => [...new Set(value.split(/[\s,]+/).filter(Boolean))]

export function DirectoryRadiusTab() {
  const client = useQueryClient()
  const directories = useQuery({ queryKey: ['admin', 'integrations', 'directory-connectors'], queryFn: () => apiFetch<{ connectors: DirectoryConnector[] }>(directoryPath) })
  const radius = useQuery({ queryKey: ['admin', 'integrations', 'radius-clients'], queryFn: () => apiFetch<{ clients: RadiusClient[] }>(radiusPath) })
  const [directoryEdit, setDirectoryEdit] = useState<DirectoryConnector | 'new' | null>(null)
  const [radiusEdit, setRadiusEdit] = useState<RadiusClient | 'new' | null>(null)
  const [deleteDirectory, setDeleteDirectory] = useState<string | null>(null)
  const [deleteRadius, setDeleteRadius] = useState<string | null>(null)
  const [oneTimeToken, setOneTimeToken] = useState('')
  const refresh = () => Promise.all([client.invalidateQueries({ queryKey: ['admin', 'integrations', 'directory-connectors'] }), client.invalidateQueries({ queryKey: ['admin', 'integrations', 'radius-clients'] })])
  const directoryToggle = useMutation({
    mutationFn: (row: DirectoryConnector) => apiFetch(`${directoryPath}/${encodeURIComponent(row.slug)}/${row.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: () => toast.success('디렉터리 커넥터 상태를 바꿨어요.'), onError: () => toast.error('상태를 바꾸지 못했어요.'), onSettled: refresh,
  })
  const directoryDelete = useMutation({ mutationFn: (slug: string) => apiFetch(`${directoryPath}/${encodeURIComponent(slug)}`, { method: 'DELETE' }), onSuccess: () => { setDeleteDirectory(null); toast.success('디렉터리 커넥터를 삭제했어요.') }, onError: () => toast.error('먼저 비활성화한 뒤 삭제해 주세요.'), onSettled: refresh })
  const rotate = useMutation({
    mutationFn: (slug: string) => apiFetch<{ agentToken: string }>(`${directoryPath}/${encodeURIComponent(slug)}/rotate-token`, { method: 'POST' }),
    onSuccess: ({ agentToken }) => setOneTimeToken(agentToken), onError: () => toast.error('에이전트 토큰을 다시 발급하지 못했어요.'), onSettled: refresh,
  })
  const radiusToggle = useMutation({ mutationFn: (row: RadiusClient) => apiFetch(`${radiusPath}/${row.id}/${row.enabled ? 'disable' : 'enable'}`, { method: 'POST' }), onSuccess: () => toast.success('RADIUS 클라이언트 상태를 바꿨어요.'), onError: () => toast.error('상태를 바꾸지 못했어요.'), onSettled: refresh })
  const radiusDelete = useMutation({ mutationFn: (id: string) => apiFetch(`${radiusPath}/${id}`, { method: 'DELETE' }), onSuccess: () => { setDeleteRadius(null); toast.success('RADIUS 클라이언트를 삭제했어요.') }, onError: () => toast.error('먼저 비활성화한 뒤 삭제해 주세요.'), onSettled: refresh })
  return <section className="flex flex-col gap-8">
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3"><div className="flex max-w-2xl flex-col gap-1"><h2 className="text-md font-semibold text-ink">AD / LDAP 디렉터리 커넥터</h2><p className="text-[13px] text-ink-2">디렉터리 에이전트가 사용자와 그룹을 동기화해요.</p></div><Button size="sm" onClick={() => setDirectoryEdit('new')}><PlusIcon data-icon="inline-start" />커넥터 추가</Button></div>
      {directories.isPending ? <Skeleton className="h-40 w-full rounded-md" /> : directories.error ? <p className="text-sm text-destructive">커넥터 목록을 불러오지 못했어요.</p> : directories.data.connectors.length === 0 ? <p className="rounded-md border border-dashed p-6 text-sm text-ink-3">등록한 디렉터리 커넥터가 없어요.</p> : <div className="grid gap-4 lg:grid-cols-2">{directories.data.connectors.map(row => <Card key={row.id}><CardHeader><CardTitle>{row.name}</CardTitle><CardDescription className="font-mono">{row.slug}</CardDescription><CardAction className="flex gap-1"><Badge variant="secondary">{row.kind === 'active_directory' ? 'Active Directory' : 'OpenLDAP'}</Badge><Badge variant={row.enabled ? 'success' : 'outline'}>{row.enabled ? '사용 중' : '꺼짐'}</Badge></CardAction></CardHeader><CardContent><p className="text-sm text-ink-2">허용 도메인: {JSON.parse(row.allowed_domains || '[]').join(', ') || '제한 없음'}</p><p className="mt-2 text-sm text-ink-2">그룹 동기화: {row.sync_groups ? '사용' : '사용 안 함'}</p></CardContent><CardFooter className="gap-2"><Button size="sm" variant="outline" onClick={() => directoryToggle.mutate(row)}>{row.enabled ? '비활성화' : '활성화'}</Button><Button size="sm" variant="ghost" onClick={() => setDirectoryEdit(row)}>수정</Button><Button size="sm" variant="ghost" onClick={() => rotate.mutate(row.slug)}>토큰 다시 발급</Button><Button size="sm" variant="destructive-ghost" disabled={!!row.enabled} onClick={() => setDeleteDirectory(row.slug)}>삭제</Button></CardFooter></Card>)}</div>}
    </section>
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3"><div className="flex max-w-2xl flex-col gap-1"><h2 className="text-md font-semibold text-ink">RADIUS 클라이언트 (VPN · Wi-Fi)</h2><p className="text-[13px] text-ink-2">VPN과 Wi-Fi 장비의 NAS 식별자, 허용 IP와 추가 인증을 관리해요.</p></div><Button size="sm" onClick={() => setRadiusEdit('new')}><PlusIcon data-icon="inline-start" />클라이언트 추가</Button></div>
      {radius.isPending ? <Skeleton className="h-40 w-full rounded-md" /> : radius.error ? <p className="text-sm text-destructive">RADIUS 목록을 불러오지 못했어요.</p> : radius.data.clients.length === 0 ? <p className="rounded-md border border-dashed p-6 text-sm text-ink-3">등록한 RADIUS 클라이언트가 없어요.</p> : <div className="grid gap-4 lg:grid-cols-2">{radius.data.clients.map(row => <Card key={row.id}><CardHeader><CardTitle>{row.name}</CardTitle><CardDescription className="font-mono">{row.nas_identifier}</CardDescription><CardAction><Badge variant={row.enabled ? 'success' : 'outline'}>{row.enabled ? '사용 중' : '꺼짐'}</Badge></CardAction></CardHeader><CardContent className="flex flex-wrap gap-2"><Badge variant="secondary">{row.requireOtp ? 'OTP 필수' : 'OTP 선택 안 함'}</Badge><Badge variant="outline">허용 IP {row.allowedIps.length || '전체'}</Badge><Badge variant="outline">허용 그룹 {row.allowedGroupIds.length || '전체'}</Badge></CardContent><CardFooter className="gap-2"><Button size="sm" variant="outline" onClick={() => radiusToggle.mutate(row)}>{row.enabled ? '비활성화' : '활성화'}</Button><Button size="sm" variant="ghost" onClick={() => setRadiusEdit(row)}>수정</Button><Button size="sm" variant="destructive-ghost" disabled={row.enabled} onClick={() => setDeleteRadius(row.id)}>삭제</Button></CardFooter></Card>)}</div>}
    </section>
    {directoryEdit && <DirectoryDialog existing={directoryEdit === 'new' ? undefined : directoryEdit} onClose={() => setDirectoryEdit(null)} onSaved={refresh} onToken={setOneTimeToken} />}
    {radiusEdit && <RadiusDialog existing={radiusEdit === 'new' ? undefined : radiusEdit} onClose={() => setRadiusEdit(null)} onSaved={refresh} />}
    <ConfirmDialog open={!!deleteDirectory} title="디렉터리 커넥터를 삭제할까요?" description="비활성화된 커넥터만 삭제할 수 있어요. 연결 정보와 동기화 연결이 함께 삭제돼요." confirmLabel="삭제" pending={directoryDelete.isPending} onCancel={() => setDeleteDirectory(null)} onConfirm={() => deleteDirectory && directoryDelete.mutate(deleteDirectory)} />
    <ConfirmDialog open={!!deleteRadius} title="RADIUS 클라이언트를 삭제할까요?" description="먼저 비활성화한 클라이언트만 삭제할 수 있어요." confirmLabel="삭제" pending={radiusDelete.isPending} onCancel={() => setDeleteRadius(null)} onConfirm={() => deleteRadius && radiusDelete.mutate(deleteRadius)} />
    <Dialog open={!!oneTimeToken} onOpenChange={open => !open && setOneTimeToken('')}><DialogContent><DialogHeader><DialogTitle>에이전트 토큰을 안전하게 저장해 주세요</DialogTitle><DialogDescription>토큰은 지금 한 번만 표시돼요. 에이전트 설정에 복사해 주세요.</DialogDescription></DialogHeader><CopyField label="에이전트 토큰" value={oneTimeToken} /><DialogFooter><Button onClick={() => setOneTimeToken('')}>완료</Button></DialogFooter></DialogContent></Dialog>
  </section>
}

function DirectoryDialog({ existing, onClose, onSaved, onToken }: { existing?: DirectoryConnector; onClose: () => void; onSaved: () => Promise<unknown>; onToken: (token: string) => void }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [slug, setSlug] = useState(existing?.slug ?? '')
  const [kind, setKind] = useState<DirectoryConnector['kind']>(existing?.kind ?? 'active_directory')
  const [domains, setDomains] = useState(existing ? JSON.parse(existing.allowed_domains || '[]').join(', ') as string : '')
  const [syncGroups, setSyncGroups] = useState(existing ? existing.sync_groups === 1 : true)
  const save = useMutation({ mutationFn: () => apiFetch<{ agentToken?: string }>(existing ? `${directoryPath}/${encodeURIComponent(existing.slug)}` : directoryPath, { method: existing ? 'PUT' : 'POST', body: JSON.stringify(existing ? { name, allowedDomains: list(domains), syncGroups } : { name, slug, kind, allowedDomains: list(domains), syncGroups }) }), onSuccess: async result => { await onSaved(); onClose(); if (result.agentToken) onToken(result.agentToken); toast.success('디렉터리 커넥터를 저장했어요.') }, onError: () => toast.error('입력한 값을 확인해 주세요.') })
  function submit(event: FormEvent) { event.preventDefault(); save.mutate() }
  return <Dialog open onOpenChange={open => !open && !save.isPending && onClose()}><DialogContent><DialogHeader><DialogTitle>디렉터리 커넥터 {existing ? '수정' : '추가'}</DialogTitle><DialogDescription>디렉터리와 동기화할 도메인과 그룹을 정해요.</DialogDescription></DialogHeader><form onSubmit={submit} className="flex flex-col gap-4"><FieldGroup><Field><FieldLabel htmlFor="dir-name">이름</FieldLabel><Input id="dir-name" required value={name} onChange={event => setName(event.target.value)} /></Field>{!existing && <><Field><FieldLabel htmlFor="dir-slug">식별자</FieldLabel><Input id="dir-slug" required pattern="[a-z0-9][a-z0-9-]{0,63}" value={slug} onChange={event => setSlug(event.target.value)} /></Field><Field><FieldLabel htmlFor="dir-kind">종류</FieldLabel><Select value={kind} onValueChange={value => setKind(value as DirectoryConnector['kind'])}><SelectTrigger id="dir-kind"><SelectValue /></SelectTrigger><SelectContent><SelectGroup><SelectItem value="active_directory">Active Directory</SelectItem><SelectItem value="openldap">OpenLDAP</SelectItem></SelectGroup></SelectContent></Select></Field></>}<Field><FieldLabel htmlFor="dir-domains">허용 이메일 도메인</FieldLabel><Textarea id="dir-domains" value={domains} onChange={event => setDomains(event.target.value)} placeholder="example.com, partner.example" /></Field><Field orientation="horizontal"><FieldContent><FieldLabel htmlFor="dir-groups">그룹 동기화</FieldLabel><FieldDescription>커넥터가 관리하는 그룹 구성원을 동기화해요.</FieldDescription></FieldContent><Switch id="dir-groups" checked={syncGroups} onCheckedChange={setSyncGroups} /></Field></FieldGroup><DialogFooter><Button type="button" variant="outline" onClick={onClose}>취소</Button><Button disabled={save.isPending}>{existing ? '저장' : '추가'}</Button></DialogFooter></form></DialogContent></Dialog>
}

function RadiusDialog({ existing, onClose, onSaved }: { existing?: RadiusClient; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [nas, setNas] = useState(existing?.nas_identifier ?? '')
  const [secret, setSecret] = useState('')
  const [ips, setIps] = useState(existing?.allowedIps.join(', ') ?? '')
  const [groups, setGroups] = useState(existing?.allowedGroupIds.join(', ') ?? '')
  const [requireOtp, setRequireOtp] = useState(existing?.requireOtp ?? true)
  const save = useMutation({ mutationFn: () => apiFetch<{ sharedSecret?: string }>(existing ? `${radiusPath}/${existing.id}` : radiusPath, { method: existing ? 'PUT' : 'POST', body: JSON.stringify({ name, nasIdentifier: nas, ...(secret ? { sharedSecret: secret } : {}), allowedIps: list(ips), allowedGroupIds: list(groups), requireOtp }) }), onSuccess: async result => { await onSaved(); onClose(); if (result.sharedSecret) toast.success(`클라이언트를 만들었어요. 발급된 비밀키: ${result.sharedSecret}`); else toast.success('RADIUS 클라이언트를 저장했어요.') }, onError: () => toast.error('입력한 값을 확인해 주세요.') })
  function submit(event: FormEvent) { event.preventDefault(); save.mutate() }
  return <Dialog open onOpenChange={open => !open && !save.isPending && onClose()}><DialogContent><DialogHeader><DialogTitle>RADIUS 클라이언트 {existing ? '수정' : '추가'}</DialogTitle><DialogDescription>NAS 식별자와 인증 정책을 설정해요. 비밀키를 비우면 기존 값이 유지돼요.</DialogDescription></DialogHeader><form onSubmit={submit} className="flex flex-col gap-4"><FieldGroup><Field><FieldLabel htmlFor="radius-name">이름</FieldLabel><Input id="radius-name" required value={name} onChange={event => setName(event.target.value)} /></Field><Field><FieldLabel htmlFor="radius-nas">NAS Identifier</FieldLabel><Input id="radius-nas" required pattern="[\w.-]{1,128}" value={nas} onChange={event => setNas(event.target.value)} /></Field><Field><FieldLabel htmlFor="radius-secret">Shared Secret</FieldLabel><Input id="radius-secret" type="password" autoComplete="new-password" required={!existing} minLength={16} maxLength={512} value={secret} onChange={event => setSecret(event.target.value)} placeholder={existing ? '비워 두면 기존 비밀키를 유지해요' : '16자 이상 입력해요'} /></Field><Field><FieldLabel htmlFor="radius-ips">허용 IP</FieldLabel><Textarea id="radius-ips" value={ips} onChange={event => setIps(event.target.value)} placeholder="192.0.2.10, 192.0.2.0/24" /><FieldDescription>쉼표나 줄바꿈으로 구분해요.</FieldDescription></Field><Field><FieldLabel htmlFor="radius-groups">허용 그룹 ID</FieldLabel><Textarea id="radius-groups" value={groups} onChange={event => setGroups(event.target.value)} /></Field><Field orientation="horizontal"><FieldContent><FieldLabel htmlFor="radius-otp">OTP 인증 요구</FieldLabel><FieldDescription>등록된 HOTP 또는 인증 앱 코드도 확인해요.</FieldDescription></FieldContent><Switch id="radius-otp" checked={requireOtp} onCheckedChange={setRequireOtp} /></Field></FieldGroup><DialogFooter><Button type="button" variant="outline" onClick={onClose}>취소</Button><Button disabled={save.isPending}>저장</Button></DialogFooter></form></DialogContent></Dialog>
}
