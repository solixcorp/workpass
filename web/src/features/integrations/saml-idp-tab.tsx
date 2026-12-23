import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Empty, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { ApiError, apiFetch } from '@/lib/api'

interface SamlIdp {
  id: string
  slug: string
  name: string
  idpEntityId: string
  ssoUrl: string
  idpCertificate: string
  emailDomains: string[]
  autoLinkByEmail: boolean
  jitProvisioning: boolean
  wantAssertionsSigned: boolean
  enabled: boolean
  spEntityId: string
  spAcsUrl: string
  spMetadataUrl: string
}

const providersPath = '/api/admin/saml-identity-providers'
const providersKey = ['admin', 'integrations', 'saml-identity-providers'] as const
const providerPath = (slug: string) => `${providersPath}/${encodeURIComponent(slug)}`

function saveError(error: unknown) {
  if (error instanceof ApiError && error.status === 409) {
    return error.message === 'Provider already exists'
      ? '같은 식별자의 SAML IdP가 이미 있어요.'
      : '제공자 설정이 바뀌었어요. 목록에서 다시 열어 주세요.'
  }
  if (error instanceof ApiError && error.status === 400) return '입력한 값과 공개 HTTPS 주소, 유효한 RSA 서명 인증서를 확인해 주세요.'
  return 'SAML IdP를 저장하지 못했어요. 다시 시도해 주세요.'
}

export function SamlIdpTab() {
  const queryClient = useQueryClient()
  const providers = useQuery({ queryKey: providersKey, queryFn: () => apiFetch<{ providers: SamlIdp[] }>(providersPath) })
  const [editing, setEditing] = useState<SamlIdp | 'new' | null>(null)
  const [deleteId, setDeleteId] = useState<string | null>(null)
  const deleting = providers.data?.providers.find(provider => provider.id === deleteId && !provider.enabled)
  const refresh = () => Promise.all([
    queryClient.invalidateQueries({ queryKey: providersKey }),
    queryClient.invalidateQueries({ queryKey: ['federation', 'providers'] }),
  ])
  const toggle = useMutation({
    mutationFn: (provider: SamlIdp) => apiFetch<{ provider: SamlIdp }>(`${providerPath(provider.slug)}/${provider.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: ({ provider }) => toast.success(provider.enabled ? 'SAML IdP를 활성화했어요.' : 'SAML IdP를 비활성화했어요.'),
    onError: (error) => toast.error(error instanceof ApiError && error.status === 400
      ? '유효한 RSA 서명 인증서를 등록한 뒤 다시 시도해 주세요.'
      : 'SAML IdP의 상태를 바꾸지 못했어요.'),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (slug: string) => apiFetch<{ deleted: boolean }>(providerPath(slug), { method: 'DELETE' }),
    onSuccess: () => {
      setDeleteId(null)
      toast.success('SAML IdP를 삭제했어요.')
    },
    onError: (error) => toast.error(error instanceof ApiError && error.status === 409
      ? '먼저 비활성화한 뒤 삭제해 주세요.'
      : 'SAML IdP를 삭제하지 못했어요.'),
    onSettled: refresh,
  })

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold text-ink">외부 SAML 로그인</h2>
          <p className="text-[13px] text-ink-2">외부 SAML 2.0 IdP로 WorkPass에 로그인할 수 있게 설정해요.</p>
        </div>
        <Button size="sm" onClick={() => setEditing('new')}><PlusIcon data-icon="inline-start" />SAML IdP 추가</Button>
      </div>
      {providers.isPending ? <Skeleton className="h-48 w-full" /> : providers.error ? (
        <Alert variant="destructive"><AlertDescription>SAML IdP 목록을 불러오지 못했어요.</AlertDescription></Alert>
      ) : providers.data.providers.length === 0 ? (
        <Empty><EmptyTitle>등록한 SAML IdP가 없어요.</EmptyTitle></Empty>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {providers.data.providers.map(provider => (
            <Card key={provider.id} className="min-w-0">
              <CardHeader>
                <CardTitle className="break-words">{provider.name}</CardTitle>
                <CardDescription className="break-all">{provider.idpEntityId}</CardDescription>
                <CardAction><Badge variant={provider.enabled ? 'success' : 'outline'}>{provider.enabled ? '사용 중' : '꺼짐'}</Badge></CardAction>
              </CardHeader>
              <CardContent>
                <dl className="flex flex-col gap-3">
                  <div><dt className="text-xs text-ink-3">이메일 도메인</dt><dd className="break-all text-sm">{provider.emailDomains.join(', ') || '제한 없음'}</dd></div>
                  <div><dt className="mb-1 text-xs text-ink-3">SP Entity ID</dt><dd><CopyField label={`${provider.name} SP Entity ID`} value={provider.spEntityId} /></dd></div>
                  <div><dt className="mb-1 text-xs text-ink-3">SP ACS URL</dt><dd><CopyField label={`${provider.name} SP ACS URL`} value={provider.spAcsUrl} /></dd></div>
                  <div><dt className="mb-1 text-xs text-ink-3">SP 메타데이터 URL</dt><dd><CopyField label={`${provider.name} SP 메타데이터 URL`} value={provider.spMetadataUrl} /></dd></div>
                </dl>
              </CardContent>
              <CardFooter className="gap-2">
                <Button size="sm" variant="outline" disabled={toggle.isPending || remove.isPending} onClick={() => toggle.mutate(provider)}>{provider.enabled ? '비활성화' : '활성화'}</Button>
                <Button size="sm" variant="ghost" disabled={toggle.isPending || remove.isPending} onClick={() => setEditing(provider)}>수정</Button>
                <Button size="sm" variant="destructive-ghost" disabled={provider.enabled || toggle.isPending || remove.isPending} title={provider.enabled ? '비활성화한 뒤 삭제할 수 있어요.' : undefined} onClick={() => setDeleteId(provider.id)}>삭제</Button>
              </CardFooter>
            </Card>
          ))}
        </div>
      )}
      {editing && <SamlIdpDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
      <ConfirmDialog open={!!deleting} title="SAML IdP를 삭제할까요?"
        description="삭제하면 이 제공자의 설정과 WorkPass 계정 연결 정보가 사라져요."
        details={deleting ? [{ label: '이름', value: deleting.name }, { label: '식별자', value: deleting.slug }] : undefined}
        confirmLabel="삭제" pending={remove.isPending} onCancel={() => setDeleteId(null)} onConfirm={() => deleting && remove.mutate(deleting.slug)} />
    </section>
  )
}

function SamlIdpDialog({ existing, onClose, onSaved }: { existing?: SamlIdp; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [slug, setSlug] = useState(existing?.slug ?? '')
  const [name, setName] = useState(existing?.name ?? '')
  const [entityId, setEntityId] = useState(existing?.idpEntityId ?? '')
  const [ssoUrl, setSsoUrl] = useState(existing?.ssoUrl ?? '')
  const [cert, setCert] = useState(existing?.idpCertificate ?? '')
  const [domains, setDomains] = useState(existing?.emailDomains.join(', ') ?? '')
  const [link, setLink] = useState(existing?.autoLinkByEmail ?? true)
  const [jit, setJit] = useState(existing?.jitProvisioning ?? false)
  const [assertionSignature, setAssertionSignature] = useState(existing?.wantAssertionsSigned ?? true)
  const save = useMutation({
    mutationFn: () => apiFetch(existing ? providerPath(existing.slug) : providersPath, {
      method: existing ? 'PUT' : 'POST',
      body: JSON.stringify({
        slug, name: name.trim(), idpEntityId: entityId.trim(), ssoUrl: ssoUrl.trim(), idpCertificate: cert.trim(),
        emailDomains: [...new Set(domains.trim().toLowerCase().split(/[\s,]+/).filter(Boolean))],
        autoLinkByEmail: link, jitProvisioning: jit, wantAssertionsSigned: assertionSignature,
      }),
    }),
    onSuccess: async () => {
      toast.success('SAML IdP를 저장했어요.')
      await onSaved()
      onClose()
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!save.isPending) save.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>SAML IdP {existing ? '수정' : '추가'}</DialogTitle>
          <DialogDescription>파트너 IdP의 SSO 설정과 서명 인증서를 입력해 주세요.</DialogDescription>
        </DialogHeader>
        <form className="flex min-w-0 flex-col gap-4" onSubmit={submit}>
          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="saml-idp-name">이름</FieldLabel>
              <Input id="saml-idp-name" required maxLength={200} value={name} onChange={event => setName(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="saml-idp-slug">식별자</FieldLabel>
              <Input id="saml-idp-slug" required readOnly={!!existing} maxLength={64} pattern="[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?" placeholder="partner-saml" spellCheck={false} value={slug} onChange={event => setSlug(event.target.value)} />
              <FieldDescription>SP 메타데이터 주소에 쓰여요. 저장한 뒤에는 바꿀 수 없어요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="saml-idp-entity">IdP Entity ID</FieldLabel>
              <Input id="saml-idp-entity" required maxLength={2048} spellCheck={false} value={entityId} onChange={event => setEntityId(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="saml-idp-sso">IdP SSO URL</FieldLabel>
              <Input id="saml-idp-sso" type="url" required maxLength={2048} placeholder="https://idp.example.com/saml/sso" spellCheck={false} value={ssoUrl} onChange={event => setSsoUrl(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="saml-idp-cert">IdP 서명 인증서</FieldLabel>
              <Textarea id="saml-idp-cert" required maxLength={16384} rows={4} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} value={cert} onChange={event => setCert(event.target.value)} />
              <FieldDescription>RSA 공개 인증서를 PEM 형식으로 붙여 넣어 주세요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="saml-idp-domains">허용할 이메일 도메인</FieldLabel>
              <Textarea id="saml-idp-domains" rows={2} placeholder="partner.com, example.com" spellCheck={false} value={domains} onChange={event => setDomains(event.target.value)} />
              <FieldDescription>쉼표나 줄바꿈으로 구분해요. 비워 두면 모든 도메인을 허용해요.</FieldDescription>
            </Field>
            <Field orientation="horizontal">
              <FieldContent><FieldLabel htmlFor="saml-idp-link">이메일 자동 연결</FieldLabel><FieldDescription>이메일 주소가 같은 기존 일반 계정에 연결해요.</FieldDescription></FieldContent>
              <Switch id="saml-idp-link" checked={link} onCheckedChange={setLink} />
            </Field>
            <Field orientation="horizontal">
              <FieldContent><FieldLabel htmlFor="saml-idp-jit">첫 로그인 계정 생성</FieldLabel><FieldDescription>기존 계정이 없으면 첫 로그인 때 계정을 만들어요.</FieldDescription></FieldContent>
              <Switch id="saml-idp-jit" checked={jit} onCheckedChange={setJit} />
            </Field>
            <Field orientation="horizontal">
              <FieldContent><FieldLabel htmlFor="saml-idp-signature">Assertion 서명 필수</FieldLabel><FieldDescription>끄면 SAML 응답 전체의 서명으로도 확인해요.</FieldDescription></FieldContent>
              <Switch id="saml-idp-signature" checked={assertionSignature} onCheckedChange={setAssertionSignature} />
            </Field>
          </FieldGroup>
          {save.error && <Alert variant="destructive"><AlertDescription>{saveError(save.error)}</AlertDescription></Alert>}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>취소</Button>
            <Button type="submit" disabled={save.isPending}>{save.isPending && <Spinner data-icon="inline-start" />}저장</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
