import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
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
import { formatDateTime } from '@/lib/format'
import { groupsQuery } from '@/lib/integrations'

export type PamTarget = {
  id: string; slug: string; name: string; protocol: 'ssh' | 'rdp'; hostname: string; port: number
  allowedPrincipals: string[]; requireMfa: boolean; maxTtlSeconds: number
}
type Target = PamTarget & { allowedGroupIds: string[]; hasBastionSecret: boolean; enabled: boolean }
type Grant = {
  id: string; serial: number; email: string; targetName: string; protocol: 'ssh' | 'rdp'; principals: string[]
  expiresAt: string; revokedAt: string | null; consumedAt: string | null
}
type Confirmation = { operation: 'rotate' } | { operation: 'delete'; target: Target } | { operation: 'revoke'; grant: Grant }
const path = '/api/admin/pam'
const queryKey = ['admin', 'integrations', 'pam'] as const
const targetPath = (slug: string) => `${path}/targets/${encodeURIComponent(slug)}`

export function PamTab() {
  const client = useQueryClient()
  const ca = useQuery({ queryKey: [...queryKey, 'ca'], queryFn: () => apiFetch<{ opensshPublicKey: string; rotatedAt: string }>(`${path}/ca`) })
  const targets = useQuery({ queryKey: [...queryKey, 'targets'], queryFn: () => apiFetch<{ targets: Target[] }>(`${path}/targets`) })
  const grants = useQuery({ queryKey: [...queryKey, 'grants'], queryFn: () => apiFetch<{ grants: Grant[] }>(`${path}/grants`) })
  const [editing, setEditing] = useState<Target | 'new' | null>(null)
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null)
  const refresh = () => Promise.all([
    client.invalidateQueries({ queryKey }),
    client.invalidateQueries({ queryKey: ['pam', 'targets'] }),
  ])
  const action = useMutation({
    mutationFn: (input: Confirmation | { operation: 'toggle'; target: Target }) => {
      switch (input.operation) {
        case 'rotate': return apiFetch(`${path}/ca/rotate`, { method: 'POST' })
        case 'delete': return apiFetch(targetPath(input.target.slug), { method: 'DELETE' })
        case 'revoke': return apiFetch(`${path}/grants/${encodeURIComponent(input.grant.id)}/revoke`, { method: 'POST' })
        case 'toggle': return apiFetch(`${targetPath(input.target.slug)}/${input.target.enabled ? 'disable' : 'enable'}`, { method: 'POST' })
      }
    },
    onSuccess: () => {
      setConfirmation(null)
      toast.success('변경 사항을 저장했어요.')
    },
    onError: () => toast.error('변경 사항을 저장하지 못했어요. 현재 상태를 확인해 주세요.'),
    onSettled: refresh,
  })

  const confirmTitle = confirmation?.operation === 'rotate' ? 'SSH CA 키를 교체할까요?' :
    confirmation?.operation === 'delete' ? '접속 대상을 삭제할까요?' : '접속 권한을 철회할까요?'
  const confirmDescription = confirmation?.operation === 'rotate' ? 'SSH 서버의 TrustedUserCAKeys 파일에 새 공개 키를 배포한 뒤 새 인증서로 접속할 수 있어요.' :
    confirmation?.operation === 'delete' ? `‘${confirmation.target.name}’의 설정과 발급 기록이 삭제돼요.` :
    confirmation?.operation === 'revoke' && confirmation.grant.protocol === 'ssh' ? 'SSH 서버에서 차단하려면 철회한 일련번호를 서버의 RevokedKeys 목록에 배포하세요.' :
    '발급된 RDP 티켓으로 새 접속을 시작할 수 없어요.'

  return (
    <section className="flex flex-col gap-5">
      <h2 className="text-md font-semibold text-ink">인프라 특권 접근</h2>
      <Card>
        <CardHeader>
          <CardTitle>OpenSSH 사용자 인증서 CA</CardTitle>
          <CardDescription>공개 키를 SSH 서버의 <code>/etc/ssh/ca.pub</code>에 저장하고 <code>TrustedUserCAKeys /etc/ssh/ca.pub</code>를 설정하세요.</CardDescription>
          <CardAction><Button size="sm" variant="outline" disabled={!ca.data || action.isPending} onClick={() => setConfirmation({ operation: 'rotate' })}>CA 키 교체</Button></CardAction>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {ca.isPending ? <Skeleton className="h-8" /> : ca.isError ? <Alert variant="destructive"><AlertDescription>SSH CA를 불러오지 못했어요.</AlertDescription></Alert> : (
            <>
              <CopyField value={ca.data.opensshPublicKey} label="OpenSSH CA 공개 키" />
              <p className="text-xs text-ink-2">마지막 교체 {formatDateTime(ca.data.rotatedAt)}</p>
              <p className="text-xs text-ink-2">서버별로 접근 범위를 제한하려면 <code>AuthorizedPrincipalsFile</code>에서 서버 전용 프린시펄을 허용하거나, <code>AuthorizedPrincipalsCommand</code>에서 키 ID에 포함된 서버 식별자를 확인해요.</p>
            </>
          )}
        </CardContent>
      </Card>

      <section className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-ink">접속 대상</h3>
          <Button size="sm" onClick={() => setEditing('new')}><PlusIcon data-icon="inline-start" />대상 추가</Button>
        </div>
        {targets.isPending ? <Skeleton className="h-28" /> : targets.isError ? (
          <Alert variant="destructive"><AlertDescription>접속 대상 목록을 불러오지 못했어요.</AlertDescription></Alert>
        ) : targets.data.targets.length === 0 ? (
          <Empty><EmptyTitle>등록된 서버가 없어요.</EmptyTitle></Empty>
        ) : (
          <div className="grid gap-3 lg:grid-cols-2">
            {targets.data.targets.map((target) => (
              <Card key={target.id} className="min-w-0">
                <CardHeader>
                  <CardTitle className="break-words">{target.name}</CardTitle>
                  <CardDescription className="break-all font-mono">{target.hostname}:{target.port}</CardDescription>
                  <CardAction className="flex gap-1">
                    <Badge variant="secondary">{target.protocol.toUpperCase()}</Badge>
                    <Badge variant={target.enabled ? 'success' : 'outline'}>{target.enabled ? '사용 중' : '꺼짐'}</Badge>
                  </CardAction>
                </CardHeader>
                <CardContent className="flex flex-col gap-1 text-sm text-ink-2">
                  <p className="break-words">접속 계정 {target.allowedPrincipals.join(', ') || '없음'}</p>
                  <p>허용 그룹 {target.allowedGroupIds.length}개 · {target.requireMfa ? '다중 인증 필요' : '다중 인증 선택'}</p>
                </CardContent>
                <CardFooter className="flex-wrap gap-2">
                  <Button size="sm" variant="outline" disabled={action.isPending} onClick={() => action.mutate({ operation: 'toggle', target })}>{target.enabled ? '비활성화' : '활성화'}</Button>
                  <Button size="sm" variant="ghost" disabled={action.isPending} onClick={() => setEditing(target)}>수정</Button>
                  <Button size="sm" variant="destructive-ghost" disabled={target.enabled || action.isPending} onClick={() => setConfirmation({ operation: 'delete', target })}>삭제</Button>
                </CardFooter>
              </Card>
            ))}
          </div>
        )}
      </section>

      <section className="flex flex-col gap-3">
        <h3 className="text-sm font-semibold text-ink">만료 전 발급 내역</h3>
        {grants.isPending ? <Skeleton className="h-20" /> : grants.isError ? (
          <Alert variant="destructive"><AlertDescription>발급 내역을 불러오지 못했어요.</AlertDescription></Alert>
        ) : grants.data.grants.length === 0 ? (
          <Empty><EmptyTitle>유효 기간이 남은 발급 내역이 없어요.</EmptyTitle></Empty>
        ) : (
          <ul className="flex flex-col gap-2">
            {grants.data.grants.map((grant) => (
              <li key={grant.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-card px-4 py-3">
                <div className="flex min-w-0 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="break-all text-sm font-medium">{grant.email}</span>
                    <Badge variant="secondary">{grant.protocol.toUpperCase()}</Badge>
                  </div>
                  <p className="break-words text-xs text-ink-2">{grant.targetName} · {grant.principals.join(', ')} · {formatDateTime(grant.expiresAt)}까지</p>
                  {grant.revokedAt && grant.protocol === 'ssh' && <CopyField value={`serial: ${grant.serial}`} label="SSH KRL 일련번호 항목" />}
                </div>
                {grant.revokedAt ? <Badge variant="outline">철회됨</Badge> : grant.consumedAt ? <Badge variant="outline">사용됨</Badge> : (
                  <Button size="sm" variant="destructive-ghost" disabled={action.isPending} onClick={() => setConfirmation({ operation: 'revoke', grant })}>철회</Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {editing && <TargetDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
      <ConfirmDialog open={!!confirmation} title={confirmTitle} description={confirmDescription}
        confirmLabel={confirmation?.operation === 'rotate' ? '교체' : confirmation?.operation === 'delete' ? '삭제' : '철회'}
        pending={action.isPending} onCancel={() => setConfirmation(null)} onConfirm={() => confirmation && action.mutate(confirmation)} />
    </section>
  )
}

function TargetDialog({ existing, onClose, onSaved }: { existing?: Target; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const directory = useQuery(groupsQuery)
  const [name, setName] = useState(existing?.name ?? '')
  const [slug, setSlug] = useState(existing?.slug ?? '')
  const [protocol, setProtocol] = useState(existing?.protocol ?? 'ssh')
  const [hostname, setHostname] = useState(existing?.hostname ?? '')
  const [port, setPort] = useState(existing?.port ?? 22)
  const [ttl, setTtl] = useState(existing?.maxTtlSeconds ?? 1800)
  const [principalText, setPrincipalText] = useState(existing?.allowedPrincipals.join('\n') ?? '')
  const [selectedGroups, setSelectedGroups] = useState(existing?.allowedGroupIds ?? [])
  const [secret, setSecret] = useState('')
  const [requireMfa, setRequireMfa] = useState(existing?.requireMfa ?? true)
  const [failure, setFailure] = useState('')
  const availableGroups = directory.data ?? []
  const groups = [...availableGroups, ...selectedGroups.filter((id) => !availableGroups.some((group) => group.id === id)).map((id) => ({ id, name: id }))]

  const save = useMutation({
    mutationFn: (allowedPrincipals: string[]) => apiFetch(existing ? targetPath(existing.slug) : `${path}/targets`, {
      method: existing ? 'PUT' : 'POST',
      body: JSON.stringify({
        name: name.trim(), slug, protocol, hostname: hostname.trim(), port, maxTtlSeconds: ttl,
        allowedPrincipals, allowedGroupIds: selectedGroups, requireMfa,
        bastionSecret: protocol === 'rdp' && secret ? secret : undefined,
      }),
    }),
    onSuccess: async () => {
      toast.success('접속 대상을 저장했어요.')
      onClose()
      await onSaved()
    },
    onError: (cause) => setFailure(cause instanceof ApiError && cause.status === 409 ? '식별자가 중복되었거나 접속 대상이 변경되었어요.' : '입력값을 확인하고 다시 저장해 주세요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (save.isPending) return
    const principals = [...new Set(principalText.split(/[,\n]+/).map((value) => value.trim()).filter(Boolean))]
    if (principals.length === 0 || selectedGroups.length === 0) {
      setFailure('접속 계정과 허용 그룹을 하나 이상 지정해 주세요.')
      return
    }
    setFailure('')
    save.mutate(principals)
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>접속 대상 {existing ? '수정' : '추가'}</DialogTitle>
          <DialogDescription>서버 주소, 접속에 사용할 계정과 허용할 그룹을 설정해요.</DialogDescription>
        </DialogHeader>
        <form className="flex flex-col gap-4" onSubmit={submit}>
          <FieldGroup className="gap-3">
            <Field><FieldLabel htmlFor="pam-name">이름</FieldLabel><Input id="pam-name" value={name} onChange={(event) => setName(event.target.value)} maxLength={160} required /></Field>
            <Field><FieldLabel htmlFor="pam-slug">식별자</FieldLabel><Input id="pam-slug" value={slug} onChange={(event) => setSlug(event.target.value)} maxLength={64} pattern="[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?" placeholder="production-ssh" readOnly={!!existing} required /></Field>
            <Field>
              <FieldLabel htmlFor="pam-protocol">프로토콜</FieldLabel>
              <Select value={protocol} disabled={!!existing} onValueChange={(value) => {
                setProtocol(value === 'rdp' ? 'rdp' : 'ssh')
                setPort(value === 'rdp' ? 3389 : 22)
              }}>
                <SelectTrigger id="pam-protocol"><SelectValue /></SelectTrigger>
                <SelectContent><SelectGroup><SelectItem value="ssh">SSH</SelectItem><SelectItem value="rdp">RDP</SelectItem></SelectGroup></SelectContent>
              </Select>
            </Field>
            <Field><FieldLabel htmlFor="pam-host">호스트</FieldLabel><Input id="pam-host" value={hostname} onChange={(event) => setHostname(event.target.value)} maxLength={253} spellCheck={false} required /></Field>
            <Field><FieldLabel htmlFor="pam-port">포트</FieldLabel><Input id="pam-port" type="number" min={1} max={65535} value={Number.isNaN(port) ? '' : port} onChange={(event) => setPort(event.currentTarget.valueAsNumber)} required /></Field>
            <Field>
              <FieldLabel htmlFor="pam-principals">접속 계정</FieldLabel>
              <Textarea id="pam-principals" rows={2} value={principalText} onChange={(event) => setPrincipalText(event.target.value)} required />
              <FieldDescription>프린시펄 또는 계정명을 줄바꿈이나 쉼표로 구분해 주세요.</FieldDescription>
            </Field>
            <FieldSet>
              <FieldLegend variant="label">허용 그룹</FieldLegend>
              <FieldDescription>선택한 그룹 중 하나에 속한 사용자에게 발급할 수 있어요.</FieldDescription>
              {directory.isPending && <Skeleton className="h-8" />}
              {directory.isError && <Alert variant="destructive"><AlertDescription>그룹을 불러오지 못했어요.</AlertDescription></Alert>}
              {directory.isSuccess && groups.length === 0 && <p className="text-sm text-ink-2">선택할 수 있는 그룹이 없어요.</p>}
              {groups.length > 0 && <FieldGroup className="max-h-36 gap-2 overflow-y-auto p-1">
                {groups.map((group) => (
                  <Field key={group.id} orientation="horizontal">
                    <Checkbox id={`pam-group-${group.id}`} checked={selectedGroups.includes(group.id)} onCheckedChange={(checked) => setSelectedGroups((previous) => checked === true ? [...previous, group.id] : previous.filter((id) => id !== group.id))} />
                    <FieldLabel htmlFor={`pam-group-${group.id}`}>{group.name}</FieldLabel>
                  </Field>
                ))}
              </FieldGroup>}
            </FieldSet>
            {protocol === 'ssh' ? (
              <Field><FieldLabel htmlFor="pam-max-ttl">인증서 최대 유효 시간 (초)</FieldLabel><Input id="pam-max-ttl" type="number" min={60} max={28800} value={Number.isNaN(ttl) ? '' : ttl} onChange={(event) => setTtl(event.currentTarget.valueAsNumber)} required /></Field>
            ) : (
              <Field>
                <FieldLabel htmlFor="pam-bastion-secret">Bastion 서명 비밀키</FieldLabel>
                <Input id="pam-bastion-secret" type="password" autoComplete="new-password" value={secret} onChange={(event) => setSecret(event.target.value)} minLength={32} maxLength={512} required={!existing?.hasBastionSecret} />
                <FieldDescription>32자 이상 입력하세요. {existing?.hasBastionSecret && '비워 두면 기존 값을 사용해요.'}</FieldDescription>
              </Field>
            )}
            <Field orientation="horizontal"><FieldLabel htmlFor="pam-mfa">다중 인증 요구</FieldLabel><Switch id="pam-mfa" checked={requireMfa} onCheckedChange={setRequireMfa} /></Field>
          </FieldGroup>
          {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>취소</Button>
            <Button type="submit" disabled={save.isPending}>{save.isPending && <Spinner data-icon="inline-start" />}저장</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
