import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Empty, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldContent, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { ApiError, apiFetch } from '@/lib/api'

interface CrossAppGrant {
  id: string
  name: string
  clientId: string
  issuer: string
  publicKeyJwk: JsonWebKey
  allowedResources: string[]
  allowedScopes: string[]
  allowUserDelegation: boolean
  allowedSubject: string | null
  ttlSeconds: number
  enabled: boolean
}

const GRANTS_URL = '/api/admin/cross-app-grants'
const queryKey = ['admin', 'integrations', 'cross-app-grants'] as const
const grantUrl = (id: string) => `${GRANTS_URL}/${encodeURIComponent(id)}`

export function CrossAppTab() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey, queryFn: () => apiFetch<{ grants: CrossAppGrant[] }>(GRANTS_URL) })
  const [editor, setEditor] = useState<{ grant?: CrossAppGrant } | null>(null)
  const [removing, setRemoving] = useState<CrossAppGrant | null>(null)

  const refresh = () => queryClient.invalidateQueries({ queryKey })
  const changeStatus = useMutation({
    mutationFn: ({ id, enabled }: CrossAppGrant) => apiFetch(`${grantUrl(id)}/${enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: async (_, grant) => {
      toast.success(grant.enabled ? '신뢰 설정을 껐어요.' : '신뢰 설정을 켰어요.')
      await refresh()
    },
    onError: () => toast.error('상태를 바꾸지 못했어요.'),
  })
  const remove = useMutation({
    mutationFn: (grant: CrossAppGrant) => apiFetch(grantUrl(grant.id), { method: 'DELETE' }),
    onSuccess: async () => {
      setRemoving(null)
      toast.success('신뢰 설정을 삭제했어요.')
      await refresh()
    },
    onError: () => toast.error('신뢰 설정을 삭제하지 못했어요.'),
  })

  if (query.isPending) return <Skeleton className="h-48 w-full" />
  if (query.isError) return <Alert variant="destructive"><AlertDescription>신뢰 설정을 불러오지 못했어요.</AlertDescription></Alert>

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold text-ink">Cross-App 액세스</h2>
          <p className="text-sm text-ink-2">앱과 AI 에이전트가 JWT Bearer로 접근할 리소스와 ID-JAG 사용자 위임 범위를 설정해요.</p>
        </div>
        <Button size="sm" onClick={() => setEditor({})}><PlusIcon data-icon="inline-start" />신뢰 설정 추가</Button>
      </div>
      <Card size="sm">
        <CardHeader>
          <CardTitle>토큰 발급 및 검증</CardTitle>
          <CardDescription>클라이언트가 사용할 토큰 발급 주소와 서명 검증용 공개 키 주소예요.</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2">
          <div className="min-w-0">
            <p className="mb-1 text-xs text-ink-2">토큰 발급 주소</p>
            <CopyField label="토큰 발급 주소" value={`${window.location.origin}/api/oauth2/jwt-bearer/token`} />
          </div>
          <div className="min-w-0">
            <p className="mb-1 text-xs text-ink-2">JWKS 주소</p>
            <CopyField label="JWKS 주소" value={`${window.location.origin}/api/oauth2/jwt-bearer/jwks`} />
          </div>
        </CardContent>
      </Card>
      {query.data.grants.length === 0 ? (
        <Empty><EmptyHeader><EmptyTitle>등록한 신뢰 설정이 없어요.</EmptyTitle></EmptyHeader></Empty>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {query.data.grants.map((grant) => (
            <Card key={grant.id} size="sm" className="min-w-0">
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="break-all">{grant.name}</CardTitle>
                  <Badge variant={grant.enabled ? 'secondary' : 'outline'}>{grant.enabled ? '사용 중' : '꺼짐'}</Badge>
                  {grant.allowUserDelegation && <Badge variant="outline">사용자 위임</Badge>}
                </div>
                <CardDescription className="break-all">{grant.issuer}</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <CopyField label={`${grant.name} Client ID`} value={grant.clientId} />
                <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 text-xs">
                  <dt className="text-ink-2">리소스</dt>
                  <dd className="break-all">{grant.allowedResources.join(', ') || '허용한 리소스가 없어요.'}</dd>
                  <dt className="text-ink-2">스코프</dt>
                  <dd className="break-all">{grant.allowedScopes.join(', ') || '허용한 스코프가 없어요.'}</dd>
                </dl>
              </CardContent>
              <CardFooter className="mt-auto gap-2">
                <div className="mr-auto flex items-center gap-2">
                  <Switch id={`cross-app-enabled-${grant.id}`} checked={grant.enabled} disabled={changeStatus.isPending || remove.isPending} onCheckedChange={() => changeStatus.mutate(grant)} />
                  <label htmlFor={`cross-app-enabled-${grant.id}`} className="text-sm">사용<span className="sr-only"> ({grant.name})</span></label>
                </div>
                <Button size="sm" variant="outline" onClick={() => setEditor({ grant })}>수정</Button>
                <Button size="sm" variant="destructive-ghost" onClick={() => setRemoving(grant)}>삭제</Button>
              </CardFooter>
            </Card>
          ))}
        </div>
      )}
      {editor && (
        <GrantDialog grant={editor.grant} onClose={() => setEditor(null)} onSaved={refresh} />
      )}
      <ConfirmDialog
        open={removing !== null}
        title={`${removing?.name ?? '이 신뢰 설정'}을 삭제할까요?`}
        description="삭제하면 이 설정으로 새 토큰을 발급할 수 없어요. 이미 발급된 토큰은 만료될 때까지 유효해요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => { if (removing) remove.mutate(removing) }}
        onCancel={() => setRemoving(null)}
      />
    </section>
  )
}

function GrantDialog({ grant, onClose, onSaved }: {
  grant?: CrossAppGrant
  onClose: () => void
  onSaved: () => Promise<unknown>
}) {
  const [delegation, setDelegation] = useState(grant?.allowUserDelegation ?? false)
  const [allowedSubject, setAllowedSubject] = useState(grant?.allowedSubject ?? '')
  const [jwkInvalid, setJwkInvalid] = useState(false)
  const save = useMutation({
    mutationFn: (body: string) => apiFetch(grant ? grantUrl(grant.id) : GRANTS_URL, { method: grant ? 'PUT' : 'POST', body }),
    onSuccess: async () => {
      toast.success('신뢰 설정을 저장했어요.')
      await onSaved()
      onClose()
    },
  })

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !save.isPending) onClose() }}>
      <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{grant ? '신뢰 설정 수정' : '신뢰 설정 추가'}</DialogTitle>
          <DialogDescription>토큰 발급을 허용할 클라이언트와 서명을 검증할 공개 키를 등록해요.</DialogDescription>
        </DialogHeader>
        <form className="flex flex-col gap-4" onSubmit={(event) => {
          event.preventDefault()
          if (save.isPending) return
          save.reset()
          const form = new FormData(event.currentTarget)
          const value = (name: string) => String(form.get(name) ?? '').trim()
          let publicKeyJwk: JsonWebKey
          try {
            publicKeyJwk = JSON.parse(value('publicKeyJwk')) as JsonWebKey
            if (!publicKeyJwk || !['ES256', 'RS256'].includes(publicKeyJwk.alg ?? '')) throw new Error('Invalid JWK')
          } catch {
            setJwkInvalid(true)
            return
          }
          setJwkInvalid(false)
          save.mutate(JSON.stringify({
            name: value('name'), clientId: value('clientId'), issuer: value('issuer'), publicKeyJwk,
            allowedResources: value('allowedResources').split(/\r?\n/).map((item) => item.trim()).filter(Boolean),
            allowedScopes: value('allowedScopes').split(/\s+/).filter(Boolean), allowUserDelegation: delegation,
            allowedSubject: allowedSubject.trim() || null, ttlSeconds: Number(value('ttlSeconds')),
          }))
        }}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="cross-app-name">이름</FieldLabel>
              <Input id="cross-app-name" name="name" defaultValue={grant?.name} maxLength={200} required />
            </Field>
            <Field>
              <FieldLabel htmlFor="cross-app-client">Client ID</FieldLabel>
              <Input id="cross-app-client" name="clientId" defaultValue={grant?.clientId} required />
            </Field>
            <Field>
              <FieldLabel htmlFor="cross-app-issuer">Issuer</FieldLabel>
              <Input id="cross-app-issuer" name="issuer" defaultValue={grant?.issuer} required />
            </Field>
            <Field data-invalid={jwkInvalid}>
              <FieldLabel htmlFor="cross-app-jwk">공개 키 JWK JSON</FieldLabel>
              <Textarea id="cross-app-jwk" name="publicKeyJwk" className="font-mono" rows={4} spellCheck={false} aria-invalid={jwkInvalid}
                required defaultValue={grant ? JSON.stringify(grant.publicKeyJwk, null, 2) : ''} onChange={() => setJwkInvalid(false)} />
              {jwkInvalid ? <FieldError>공개 키 JSON과 alg 값(ES256 또는 RS256)을 확인해요.</FieldError> : <FieldDescription>alg 값이 포함된 서명 검증용 공개 키를 입력해요.</FieldDescription>}
            </Field>
            <Field>
              <FieldLabel htmlFor="cross-app-resources">허용할 리소스</FieldLabel>
              <Textarea id="cross-app-resources" name="allowedResources" rows={2} defaultValue={grant?.allowedResources.join('\n')} required />
              <FieldDescription>리소스 식별자를 한 줄에 하나씩 입력해요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="cross-app-scopes">허용할 스코프</FieldLabel>
              <Textarea id="cross-app-scopes" name="allowedScopes" rows={2} defaultValue={grant?.allowedScopes.join(' ')} />
              <FieldDescription>스코프 이름을 공백으로 구분해요.</FieldDescription>
            </Field>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="cross-app-delegate">사용자 위임 허용</FieldLabel>
                <FieldDescription id="cross-app-delegate-note">관리자 계정은 위임할 수 없어요.</FieldDescription>
              </FieldContent>
              <Switch id="cross-app-delegate" checked={delegation} aria-describedby="cross-app-delegate-note" onCheckedChange={setDelegation} />
            </Field>
            {delegation && (
              <Field>
                <FieldLabel htmlFor="cross-app-subject">위임할 사용자 ID</FieldLabel>
                <Input id="cross-app-subject" value={allowedSubject} onChange={(event) => setAllowedSubject(event.target.value)} />
                <FieldDescription>비워 두면 접근 권한이 있는 모든 활성 일반 사용자를 위임할 수 있어요.</FieldDescription>
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor="cross-app-ttl">토큰 유효 기간(초)</FieldLabel>
              <Input id="cross-app-ttl" name="ttlSeconds" type="number" min={1} max={43200} defaultValue={grant?.ttlSeconds ?? 900} required />
            </Field>
          </FieldGroup>
          {save.isError && (
            <Alert variant="destructive"><AlertDescription>
              {save.error instanceof ApiError && save.error.status === 400 ? '저장하지 못했어요. 입력값과 공개 키를 확인해요.' : '신뢰 설정을 저장하지 못했어요.'}
            </AlertDescription></Alert>
          )}
          <DialogFooter>
            <Button variant="outline" type="button" disabled={save.isPending} onClick={onClose}>취소</Button>
            <Button type="submit" disabled={save.isPending}>{save.isPending && <Spinner data-icon="inline-start" />}저장</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
