import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Empty, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { ApiError, apiFetch } from '@/lib/api'

const serversPath = '/api/admin/authorization-servers'
const serversKey = ['admin', 'integrations', 'authorization-servers'] as const
const serverPath = (slug: string) => `${serversPath}/${encodeURIComponent(slug)}`
const splitList = (value: string) => [...new Set(value.split(/[\s,]+/).filter(Boolean))]

const sources = { email: '이메일', name: '이름', groups: '소속 그룹 이름', attribute: '사용자 속성' } as const
const grants = { authorization_code: '인증 코드 (PKCE)', client_credentials: '클라이언트 자격 증명' } as const
type Source = keyof typeof sources
type Grant = keyof typeof grants
type ClaimRule = { name: string; source: Source; attribute?: string; scope?: string }
type Server = {
  id: string
  slug: string
  name: string
  description: string
  audiences: string[]
  scopes: string[]
  claimRules: ClaimRule[]
  accessTokenTtlSeconds: number
  enabled: boolean
  issuer: string
  discoveryUrl: string
  tokenUrl: string
  jwksUrl: string
}
type Policy = {
  id: string
  name: string
  enabled: boolean
  allowedClientIds: string[]
  allowedGroupIds: string[]
  allowedGrants: Grant[]
}
type ServerAction = 'enable' | 'disable' | 'rotate-key' | 'delete'
const actionMessages: Record<ServerAction, string> = {
  enable: '서버를 활성화했어요.',
  disable: '서버를 비활성화했어요.',
  'rotate-key': '서명 키를 교체했어요.',
  delete: '서버를 삭제했어요.',
}

export function AuthServersTab() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: serversKey, queryFn: () => apiFetch<{ servers: Server[] }>(serversPath) })
  const [editing, setEditing] = useState<Server | 'new' | null>(null)
  const [policyServer, setPolicyServer] = useState<Server | null>(null)
  const [confirm, setConfirm] = useState<{ server: Server; action: 'rotate-key' | 'delete' } | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: serversKey })
  const action = useMutation({
    mutationFn: ({ server, action }: { server: Server; action: ServerAction }) => {
      const path = serverPath(server.slug)
      return action === 'delete' ? apiFetch(path, { method: 'DELETE' }) : apiFetch(`${path}/${action}`, { method: 'POST' })
    },
    onSuccess: (_, { action }) => {
      toast.success(actionMessages[action])
      setConfirm(null)
    },
    onError: (error, { action }) => {
      const disableFirst = action === 'delete' && error instanceof ApiError && error.status === 409
      toast.error(disableFirst ? '먼저 서버를 비활성화해 주세요.' : '서버 설정을 바꾸지 못했어요. 다시 시도해 주세요.')
    },
    onSettled: refresh,
  })

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex max-w-2xl flex-col gap-1">
          <h2 className="text-md font-semibold text-ink">사용자 지정 인가 서버</h2>
          <p className="text-[13px] text-ink-2">API마다 발급자 주소와 서명 키를 만들고, 토큰을 받을 클라이언트를 접근 정책에서 정해요.</p>
        </div>
        <Button size="sm" onClick={() => setEditing('new')}><PlusIcon data-icon="inline-start" />서버 추가</Button>
      </div>
      {query.isPending ? <Skeleton className="h-48 w-full rounded-md" /> : query.error ? (
        <Alert variant="destructive"><AlertDescription>서버 목록을 불러오지 못했어요.</AlertDescription></Alert>
      ) : query.data.servers.length === 0 ? (
        <Empty><EmptyTitle>추가한 인가 서버가 없어요.</EmptyTitle></Empty>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {query.data.servers.map((server) => (
            <Card key={server.id} className="min-w-0">
              <CardHeader>
                <CardTitle className="break-words">{server.name}</CardTitle>
                <CardDescription className="break-words">{server.description || server.slug}</CardDescription>
                <CardAction className="flex items-center gap-2">
                  <Badge variant={server.enabled ? 'success' : 'outline'}>{server.enabled ? '활성' : '비활성'}</Badge>
                  <Switch
                    aria-label={`${server.name} 활성화`}
                    checked={server.enabled}
                    disabled={action.isPending}
                    onCheckedChange={(enabled) => action.mutate({ server, action: enabled ? 'enable' : 'disable' })}
                  />
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {[
                  ['발급자 (Issuer)', server.issuer], ['디스커버리', server.discoveryUrl],
                  ['토큰', server.tokenUrl], ['공개 서명 키 (JWKS)', server.jwksUrl],
                ].map(([label, url]) => (
                  <Field key={label}>
                    <span className="text-xs text-ink-2">{label}</span>
                    <CopyField label={`${server.name} ${label} 주소`} value={url} />
                  </Field>
                ))}
              </CardContent>
              <CardFooter className="flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => setPolicyServer(server)}>접근 정책</Button>
                <Button size="sm" variant="ghost" onClick={() => setEditing(server)}>설정 수정</Button>
                <Button size="sm" variant="ghost" disabled={action.isPending} onClick={() => setConfirm({ server, action: 'rotate-key' })}>서명 키 교체</Button>
                <Button size="sm" variant="destructive-ghost" disabled={server.enabled || action.isPending}
                  title={server.enabled ? '비활성화한 뒤 삭제할 수 있어요.' : undefined}
                  onClick={() => setConfirm({ server, action: 'delete' })}>삭제</Button>
              </CardFooter>
            </Card>
          ))}
        </div>
      )}
      {editing && <ServerDialog server={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
      {policyServer && <PolicyDialog server={policyServer} onClose={() => setPolicyServer(null)} />}
      {confirm && (
        <ConfirmDialog
          open title={confirm.action === 'delete' ? '인가 서버를 삭제할까요?' : '서명 키를 교체할까요?'}
          description={confirm.action === 'delete' ? '서버의 설정, 접근 정책, 서명 키를 삭제해요.' : '새 토큰은 새 키로 서명해요. 직전에 사용한 공개 키 하나를 계속 게시해요.'}
          details={[{ label: '발급자', value: confirm.server.issuer }]}
          confirmLabel={confirm.action === 'delete' ? '삭제' : '교체'} pending={action.isPending}
          onCancel={() => setConfirm(null)} onConfirm={() => action.mutate(confirm)}
        />
      )}
    </section>
  )
}

function ServerDialog({ server, onClose, onSaved }: { server?: Server; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [rules, setRules] = useState(() => (server?.claimRules ?? []).map((rule) => ({ ...rule, id: crypto.randomUUID() })))
  const save = useMutation({
    mutationFn: (fields: FormData) => {
      const body = {
        slug: server?.slug ?? String(fields.get('slug')).trim(),
        name: String(fields.get('name')),
        description: String(fields.get('description')),
        audiences: String(fields.get('audiences')).split('\n').map((line) => line.trim()).filter(Boolean),
        scopes: String(fields.get('scopes')).split(/\s+/).filter(Boolean),
        accessTokenTtlSeconds: Number(fields.get('ttl')),
        claimRules: rules.map(({ name, source, attribute, scope }) => ({ name, source, attribute, scope: scope?.trim() || undefined })),
      }
      return apiFetch(server ? serverPath(server.slug) : serversPath, { method: server ? 'PUT' : 'POST', body: JSON.stringify(body) })
    },
    onSuccess: async () => {
      toast.success('인가 서버를 저장했어요.')
      await onSaved()
      onClose()
    },
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    save.mutate(new FormData(event.currentTarget))
  }
  function changeRule(id: string, change: Partial<ClaimRule>) {
    setRules((current) => current.map((rule) => rule.id === id ? { ...rule, ...change } : rule))
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{server ? '인가 서버 설정' : '인가 서버 추가'}</DialogTitle>
          <DialogDescription>발급자 식별자와 이 서버에서 발급할 토큰의 내용을 정해요.</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="flex flex-col gap-5">
          <FieldGroup>
            <Field><FieldLabel htmlFor="cas-name">서버 이름</FieldLabel><Input id="cas-name" name="name" required maxLength={128} defaultValue={server?.name} /></Field>
            <Field>
              <FieldLabel htmlFor="cas-slug">발급자 식별자</FieldLabel>
              <Input id="cas-slug" name="slug" required minLength={2} maxLength={63} pattern="(?!v1$)[a-z0-9][a-z0-9\-]{1,62}" readOnly={Boolean(server)} defaultValue={server?.slug} placeholder="payments-api" />
              <FieldDescription>영문 소문자, 숫자, 하이픈을 사용해요. 저장한 뒤에는 식별자를 바꿀 수 없어요.</FieldDescription>
            </Field>
            <Field><FieldLabel htmlFor="cas-description">설명</FieldLabel><Textarea id="cas-description" name="description" rows={2} maxLength={2000} defaultValue={server?.description} /></Field>
            <Field>
              <FieldLabel htmlFor="cas-audiences">토큰 대상 (Audience)</FieldLabel>
              <Textarea id="cas-audiences" name="audiences" rows={2} required defaultValue={server?.audiences.join('\n')} placeholder="https://api.example.com" />
              <FieldDescription>한 줄에 하나씩 입력해요. 요청에 대상이 없으면 첫 번째 값을 사용해요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="cas-scopes">범위 (Scope)</FieldLabel>
              <Textarea id="cas-scopes" name="scopes" rows={2} defaultValue={server?.scopes.join('\n')} placeholder="openid payments:read" />
              <FieldDescription>공백이나 줄바꿈으로 구분해요. 인증 코드 요청에 openid를 포함하면 ID 토큰도 발급해요.</FieldDescription>
            </Field>
            <Field><FieldLabel htmlFor="cas-ttl">액세스 토큰 유효 기간 (초)</FieldLabel><Input id="cas-ttl" name="ttl" type="number" required min={1} max={86400} defaultValue={server?.accessTokenTtlSeconds ?? 3600} /></Field>
          </FieldGroup>
          <FieldSet>
            <FieldLegend>클레임 규칙</FieldLegend>
            <FieldDescription>사용자 정보를 토큰에 담아요. 범위를 지정하면 해당 범위를 요청했을 때만 담아요.</FieldDescription>
            {rules.map((rule) => (
              <FieldGroup key={rule.id} className="gap-3 rounded-md border p-3">
                <Field>
                  <FieldLabel htmlFor={`cas-claim-${rule.id}`}>클레임 이름</FieldLabel>
                  <Input id={`cas-claim-${rule.id}`} required maxLength={128} value={rule.name} onChange={(event) => changeRule(rule.id, { name: event.target.value })} />
                </Field>
                <Field>
                  <FieldLabel htmlFor={`cas-source-${rule.id}`}>값의 출처</FieldLabel>
                  <Select value={rule.source} onValueChange={(value: Source) => changeRule(rule.id, { source: value, attribute: undefined })}>
                    <SelectTrigger id={`cas-source-${rule.id}`}><SelectValue /></SelectTrigger>
                    <SelectContent><SelectGroup>{Object.entries(sources).map(([value, label]) => <SelectItem key={value} value={value}>{label}</SelectItem>)}</SelectGroup></SelectContent>
                  </Select>
                </Field>
                {rule.source === 'attribute' && (
                  <Field>
                    <FieldLabel htmlFor={`cas-attribute-${rule.id}`}>속성 키</FieldLabel>
                    <Input id={`cas-attribute-${rule.id}`} required value={rule.attribute ?? ''} onChange={(event) => changeRule(rule.id, { attribute: event.target.value })} />
                  </Field>
                )}
                <Field>
                  <FieldLabel htmlFor={`cas-scope-${rule.id}`}>필요한 범위</FieldLabel>
                  <Input id={`cas-scope-${rule.id}`} value={rule.scope ?? ''} onChange={(event) => changeRule(rule.id, { scope: event.target.value })} />
                </Field>
                <Button type="button" size="sm" variant="destructive-ghost" className="self-start" onClick={() => setRules((current) => current.filter(({ id }) => id !== rule.id))}>
                  <Trash2Icon data-icon="inline-start" />규칙 삭제
                </Button>
              </FieldGroup>
            ))}
            <Button type="button" size="sm" variant="outline" className="self-start" disabled={rules.length >= 32} onClick={() => setRules((current) => [...current, { id: crypto.randomUUID(), name: '', source: 'email' }])}>
              <PlusIcon data-icon="inline-start" />클레임 추가
            </Button>
          </FieldSet>
          {save.error && <Alert variant="destructive"><AlertDescription>{save.error instanceof ApiError && save.error.status === 409 ? '이미 사용 중인 발급자 식별자예요.' : '서버를 저장하지 못했어요. 식별자, 범위, 클레임을 확인해 주세요.'}</AlertDescription></Alert>}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>취소</Button>
            <Button disabled={save.isPending}>{save.isPending && <Spinner data-icon="inline-start" />}저장</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function PolicyDialog({ server, onClose }: { server: Server; onClose: () => void }) {
  const queryClient = useQueryClient()
  const key = [...serversKey, server.slug] as const
  const path = `${serverPath(server.slug)}/policies`
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ policies: Policy[] }>(serverPath(server.slug)) })
  const [removing, setRemoving] = useState<Policy | null>(null)
  const [selectedGrants, setSelectedGrants] = useState<Grant[]>(['authorization_code'])
  const [groupIds, setGroupIds] = useState('')
  const refresh = () => queryClient.invalidateQueries({ queryKey: key })
  const save = useMutation({
    mutationFn: (body: Omit<Policy, 'id' | 'enabled'>) => apiFetch(path, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success('접근 정책을 추가했어요.')
      await refresh()
    },
  })
  const remove = useMutation({
    mutationFn: (policy: Policy) => apiFetch(`${path}/${encodeURIComponent(policy.id)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('접근 정책을 삭제했어요.')
      setRemoving(null)
      await refresh()
    },
    onError: () => toast.error('접근 정책을 삭제하지 못했어요.'),
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    save.mutate({
      name: String(fields.get('name')),
      allowedClientIds: splitList(String(fields.get('clients'))),
      allowedGroupIds: splitList(groupIds),
      allowedGrants: selectedGrants,
    }, { onSuccess: () => { form.reset(); setGroupIds(''); setSelectedGrants(['authorization_code']) } })
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && !remove.isPending && onClose()}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{server.name} 접근 정책</DialogTitle>
          <DialogDescription>조건에 맞는 정책이 하나 이상 있을 때 토큰을 발급해요.</DialogDescription>
        </DialogHeader>
        {query.isPending ? <Skeleton className="h-16" /> : query.error ? (
          <Alert variant="destructive"><AlertDescription>접근 정책을 불러오지 못했어요.</AlertDescription></Alert>
        ) : query.data.policies.length === 0 ? (
          <Empty><EmptyTitle>등록한 접근 정책이 없어요.</EmptyTitle></Empty>
        ) : (
          <ul className="flex flex-col gap-2">
            {query.data.policies.map((policy) => (
              <li key={policy.id} className="flex items-start justify-between gap-3 rounded-md border p-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1"><span className="break-words text-sm font-medium">{policy.name}</span>{!policy.enabled && <Badge variant="outline">비활성</Badge>}</div>
                  <p className="break-all text-xs text-ink-2">클라이언트 {policy.allowedClientIds.join(', ') || '없음'}</p>
                  <p className="break-all text-xs text-ink-2">그룹 {policy.allowedGroupIds.join(', ') || '제한 없음'}</p>
                  <div className="mt-1 flex flex-wrap gap-1">{policy.allowedGrants.map((grant) => <Badge key={grant} variant="secondary">{grants[grant]}</Badge>)}</div>
                </div>
                <Button size="icon-sm" variant="destructive-ghost" aria-label={`${policy.name} 삭제`} disabled={remove.isPending} onClick={() => setRemoving(policy)}><Trash2Icon /></Button>
              </li>
            ))}
          </ul>
        )}
        <form onSubmit={submit} className="flex flex-col gap-4">
          <FieldGroup>
            <Field><FieldLabel htmlFor="cas-policy-name">새 정책 이름</FieldLabel><Input id="cas-policy-name" name="name" required maxLength={128} /></Field>
            <Field>
              <FieldLabel htmlFor="cas-policy-clients">허용할 클라이언트 ID</FieldLabel>
              <Textarea id="cas-policy-clients" name="clients" rows={2} required />
              <FieldDescription>등록된 OIDC 클라이언트 ID를 한 줄에 하나씩 입력해요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="cas-policy-groups">허용할 그룹 ID</FieldLabel>
              <Textarea id="cas-policy-groups" rows={2} value={groupIds} onChange={(event) => setGroupIds(event.target.value)} />
              <FieldDescription>그룹을 지정하면 그중 한 그룹에 속한 사용자에게만 토큰을 발급해요. 서비스 클라이언트를 허용하는 정책은 그룹을 비워요.</FieldDescription>
            </Field>
            <FieldSet>
              <FieldLegend>허용할 부여 방식</FieldLegend>
              {(Object.keys(grants) as Grant[]).map((grant) => (
                <Field key={grant} orientation="horizontal">
                  <FieldLabel htmlFor={`cas-grant-${grant}`}>{grants[grant]}</FieldLabel>
                  <Switch id={`cas-grant-${grant}`} checked={selectedGrants.includes(grant)} onCheckedChange={(enabled) => setSelectedGrants((current) => enabled ? [...current, grant] : current.filter((value) => value !== grant))} />
                </Field>
              ))}
            </FieldSet>
          </FieldGroup>
          {save.error && <Alert variant="destructive"><AlertDescription>정책을 추가하지 못했어요. 클라이언트 ID, 그룹 ID, 부여 방식을 확인해 주세요.</AlertDescription></Alert>}
          <DialogFooter><Button disabled={save.isPending || !selectedGrants.length}>{save.isPending && <Spinner data-icon="inline-start" />}정책 추가</Button></DialogFooter>
        </form>
        {removing && <ConfirmDialog open title="접근 정책을 삭제할까요?" description="이 정책으로 허용한 클라이언트의 토큰 발급 조건이 바뀌어요."
          details={[{ label: '정책', value: removing.name }]} confirmLabel="삭제" pending={remove.isPending}
          onCancel={() => setRemoving(null)} onConfirm={() => remove.mutate(removing)} />}
      </DialogContent>
    </Dialog>
  )
}
