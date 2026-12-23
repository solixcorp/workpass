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
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { ApiError, apiFetch } from '@/lib/api'
import { slugify } from '@/lib/integrations'
import type { ExternalIdentityProvider, ExternalIdpKind } from './types'

const providersPath = '/api/admin/identity-providers'
const providersKey = ['admin', 'integrations', 'identity-providers'] as const
const kindNames: Record<ExternalIdpKind, string> = { google: 'Google', microsoft: 'Microsoft', okta: 'Okta', oidc: 'OIDC' }
const defaultScopes = ['openid', 'profile', 'email']
const issuerSecretMessage = '발급자 주소의 서버가 바뀌면 클라이언트 비밀키를 다시 입력해야 해요.'
const splitList = (value: string) => [...new Set(value.split(/[\s,]+/).filter(Boolean))]
const providerPath = (slug: string) => `${providersPath}/${encodeURIComponent(slug)}`

function saveError(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 409 && error.message === 'Provider already exists') return '같은 식별자의 외부 IdP가 이미 있어요.'
    if (error.status === 409 && error.message === 'Sealing key is not configured') return '서버에 AEAD_SEALING_KEY가 설정되어 있지 않아 비밀키를 저장할 수 없어요.'
    if (error.message === 'A new client secret is required when changing the issuer origin') return issuerSecretMessage
    if (error.status === 400) return '입력한 값과 발급자 주소가 공개 HTTPS 주소인지 확인해 주세요.'
  }
  return '외부 IdP를 저장하지 못했어요. 다시 시도해 주세요.'
}

export function IdentityProvidersTab() {
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: providersKey, queryFn: () => apiFetch<{ providers: ExternalIdentityProvider[] }>(providersPath) })
  const [editing, setEditing] = useState<ExternalIdentityProvider | 'new' | null>(null)
  const [deleteId, setDeleteId] = useState<string | null>(null)
  const deleting = query.data?.providers.find((provider) => provider.id === deleteId && !provider.enabled)
  const refresh = () => Promise.all([
    queryClient.invalidateQueries({ queryKey: providersKey }),
    queryClient.invalidateQueries({ queryKey: ['federation', 'providers'] }),
  ])
  const toggle = useMutation({
    mutationFn: (provider: ExternalIdentityProvider) => apiFetch<{ provider: ExternalIdentityProvider }>(`${providerPath(provider.slug)}/${provider.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: ({ provider }) => toast.success(provider.enabled ? '외부 IdP를 활성화했어요.' : '외부 IdP를 비활성화했어요.'),
    onError: () => toast.error('외부 IdP 상태를 바꾸지 못했어요.'),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (slug: string) => apiFetch<{ deleted: true }>(providerPath(slug), { method: 'DELETE' }),
    onSuccess: () => {
      setDeleteId(null)
      toast.success('외부 IdP를 삭제했어요.')
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) {
        setDeleteId(null)
        toast.error('먼저 비활성화한 뒤 삭제할 수 있어요.')
      } else {
        toast.error('외부 IdP를 삭제하지 못했어요.')
      }
    },
    onSettled: refresh,
  })

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex max-w-2xl flex-col gap-1">
          <h2 className="text-md font-semibold text-ink">외부 로그인 제공자</h2>
          <p className="text-[13px] text-ink-2">Google, Microsoft, Okta 등 외부 OIDC 제공자에게 로그인을 맡겨요. 이메일 도메인을 지정하면 해당 도메인의 사용자를 제공자로 자동 연결해요.</p>
        </div>
        <Button size="sm" onClick={() => setEditing('new')}><PlusIcon data-icon="inline-start" />외부 IdP 추가</Button>
      </div>
      {query.isPending ? <Skeleton className="h-48 w-full rounded-md" /> : query.error ? (
        <Alert variant="destructive"><AlertDescription>외부 IdP 목록을 불러오지 못했어요.</AlertDescription></Alert>
      ) : query.data.providers.length === 0 ? (
        <Empty><EmptyTitle>등록한 외부 IdP가 없어요.</EmptyTitle></Empty>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {query.data.providers.map((provider) => (
            <Card key={provider.id} className="min-w-0">
              <CardHeader>
                <CardTitle className="break-words">{provider.name}</CardTitle>
                <CardDescription className="break-all font-mono">{provider.slug}</CardDescription>
                <CardAction className="flex flex-wrap gap-1">
                  <Badge variant="secondary">{kindNames[provider.kind]}</Badge>
                  <Badge variant={provider.enabled ? 'success' : 'outline'}>{provider.enabled ? '사용 중' : '꺼짐'}</Badge>
                </CardAction>
              </CardHeader>
              <CardContent>
                <dl className="flex flex-col gap-3">
                  <div><dt className="text-xs text-ink-3">발급자 주소</dt><dd className="break-all font-mono text-[13px]">{provider.issuer}</dd></div>
                  <div>
                    <dt className="mb-1 text-xs text-ink-3">이메일 도메인</dt>
                    <dd className="flex flex-wrap gap-1">{provider.emailDomains.length ? provider.emailDomains.map((domain) => <Badge key={domain} variant="outline" className="max-w-full break-all whitespace-normal">{domain}</Badge>) : '지정된 도메인 없음'}</dd>
                  </div>
                  <div>
                    <dt className="mb-1 text-xs text-ink-3">계정 정책</dt>
                    <dd className="flex flex-wrap gap-1">
                      <Badge variant={provider.autoLinkByEmail ? 'secondary' : 'outline'}>이메일 자동 연결{provider.autoLinkByEmail ? '' : ' 꺼짐'}</Badge>
                      <Badge variant={provider.jitProvisioning ? 'secondary' : 'outline'}>첫 로그인 계정 생성{provider.jitProvisioning ? '' : ' 꺼짐'}</Badge>
                    </dd>
                  </div>
                  <div><dt className="mb-1 text-xs text-ink-3">콜백 주소</dt><dd><CopyField label={`${provider.name} 콜백 주소`} value={provider.callbackUrl} /></dd></div>
                </dl>
              </CardContent>
              <CardFooter className="gap-2">
                <Button size="sm" variant="outline" disabled={toggle.isPending || remove.isPending} onClick={() => toggle.mutate(provider)}>{provider.enabled ? '비활성화' : '활성화'}</Button>
                <Button size="sm" variant="ghost" disabled={toggle.isPending || remove.isPending} onClick={() => setEditing(provider)}>수정</Button>
                <Button size="sm" variant="destructive-ghost" disabled={provider.enabled || toggle.isPending || remove.isPending} title={provider.enabled ? '먼저 비활성화한 뒤 삭제할 수 있어요' : undefined} onClick={() => setDeleteId(provider.id)}>삭제</Button>
              </CardFooter>
            </Card>
          ))}
        </div>
      )}
      {editing && <ProviderDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
      <ConfirmDialog open={!!deleting} title="외부 IdP를 삭제할까요?"
        description="비활성화된 외부 IdP만 삭제할 수 있어요. 삭제하면 제공자 설정과 저장된 비밀키가 사라져요."
        details={deleting ? [{ label: '이름', value: deleting.name }, { label: '식별자', value: deleting.slug }] : undefined}
        confirmLabel="삭제" pending={remove.isPending} onCancel={() => setDeleteId(null)} onConfirm={() => deleting && remove.mutate(deleting.slug)} />
    </section>
  )
}

function ProviderDialog({ existing, onClose, onSaved }: { existing?: ExternalIdentityProvider; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [manualSlug, setManualSlug] = useState(existing?.slug)
  const slug = manualSlug ?? slugify(name).replace(/-+$/, '')
  const [kind, setKind] = useState<ExternalIdpKind>(existing?.kind ?? 'oidc')
  const [issuer, setIssuer] = useState(existing?.issuer ?? '')
  const [clientId, setClientId] = useState(existing?.clientId ?? '')
  const [clientSecret, setClientSecret] = useState('')
  const [domainsText, setDomainsText] = useState(existing?.emailDomains.join(', ') ?? '')
  const [scopesText, setScopesText] = useState((existing?.scopes ?? defaultScopes).join(', '))
  const [autoLinkByEmail, setAutoLinkByEmail] = useState(existing?.autoLinkByEmail ?? true)
  const [jitProvisioning, setJitProvisioning] = useState(existing?.jitProvisioning ?? false)
  const [enabled, setEnabled] = useState(existing?.enabled ?? false)
  const [failure, setFailure] = useState('')
  const callbackUrl = existing?.callbackUrl ?? `${window.location.origin}/auth/federation/${encodeURIComponent(slug || '{식별자}')}/callback`
  const save = useMutation({
    mutationFn: ({ emailDomains, scopes }: { emailDomains: string[]; scopes: string[] }) => apiFetch<{ provider: ExternalIdentityProvider }>(existing ? providerPath(existing.slug) : providersPath, {
      method: existing ? 'PUT' : 'POST',
      body: JSON.stringify({ slug, name: name.trim(), kind, issuer: issuer.trim(), clientId: clientId.trim(), clientSecret: clientSecret.trim() ? clientSecret : undefined, scopes, emailDomains, autoLinkByEmail, jitProvisioning, enabled }),
    }),
    onSuccess: async () => {
      toast.success('외부 IdP를 저장했어요.')
      await onSaved()
      onClose()
    },
    onError: (error) => setFailure(saveError(error)),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (save.isPending) return
    if (!name.trim() || !clientId.trim()) return setFailure('이름과 클라이언트 ID를 입력해 주세요.')
    if (!/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug)) return setFailure('식별자는 영문 소문자나 숫자로 시작하고 끝나야 해요. 중간에 하이픈을 넣을 수 있어요.')
    let url: URL
    try {
      url = new URL(issuer.trim())
    } catch {
      return setFailure('발급자의 공개 HTTPS 주소를 입력해 주세요.')
    }
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return setFailure('발급자 주소는 계정 정보, 쿼리, 프래그먼트가 없는 공개 HTTPS 주소여야 해요.')
    if (!clientSecret.trim()) {
      if (!existing) return setFailure('클라이언트 비밀키를 입력해 주세요.')
      if (url.origin !== new URL(existing.issuer).origin) return setFailure(issuerSecretMessage)
    }
    const emailDomains = splitList(domainsText.toLowerCase())
    if (emailDomains.length > 50) return setFailure('이메일 도메인은 50개까지 등록할 수 있어요.')
    for (const domain of emailDomains) {
      if (domain.length > 253 || !domain.includes('.') || domain.split('.').some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
        return setFailure(`‘${domain}’은 올바른 이메일 도메인이 아니에요. partner.com처럼 입력해 주세요.`)
      }
    }
    const scopes = splitList(scopesText)
    if (scopes.length > 50 || scopes.some((scope) => !/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(scope))) return setFailure('요청 범위를 확인해 주세요. 유효한 OIDC 범위를 50개까지 입력할 수 있어요.')
    setFailure('')
    save.mutate({ emailDomains, scopes: scopes.length ? scopes : defaultScopes })
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>외부 IdP {existing ? '수정' : '추가'}</DialogTitle>
          <DialogDescription>제공자 콘솔에서 발급받은 클라이언트 정보와 로그인 정책을 설정해요.</DialogDescription>
        </DialogHeader>
        <form className="flex min-w-0 flex-col gap-4" onSubmit={submit}>
          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="idp-kind">제공자 종류</FieldLabel>
              <Select value={kind} onValueChange={(value) => {
                setKind(value as ExternalIdpKind)
                if (!existing && value === 'google' && !issuer.trim()) setIssuer('https://accounts.google.com')
              }}>
                <SelectTrigger id="idp-kind"><SelectValue /></SelectTrigger>
                <SelectContent><SelectGroup>{Object.entries(kindNames).map(([value, label]) => <SelectItem key={value} value={value}>{label}</SelectItem>)}</SelectGroup></SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-name">이름</FieldLabel>
              <Input id="idp-name" required maxLength={200} value={name} onChange={(event) => setName(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-slug">식별자</FieldLabel>
              <Input id="idp-slug" required maxLength={64} readOnly={!!existing} value={slug} onChange={(event) => setManualSlug(event.target.value)} spellCheck={false} placeholder="partner-idp" />
              <FieldDescription>콜백 주소에 쓰여요. 저장한 후에는 바꿀 수 없어요.</FieldDescription>
            </Field>
            <Field>
              <span className="text-sm font-medium">콜백 주소</span>
              <CopyField label="콜백 주소" value={callbackUrl} />
              <FieldDescription>제공자 콘솔에 리디렉션 URI로 등록해 주세요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-issuer">발급자 주소 (Issuer)</FieldLabel>
              <Input id="idp-issuer" type="url" required maxLength={2048} placeholder="https://idp.example.com" spellCheck={false} value={issuer} onChange={(event) => setIssuer(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-client-id">클라이언트 ID</FieldLabel>
              <Input id="idp-client-id" required maxLength={1024} spellCheck={false} value={clientId} onChange={(event) => setClientId(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-secret">클라이언트 비밀키</FieldLabel>
              <Input id="idp-secret" type="password" autoComplete="new-password" required={!existing} maxLength={4096} placeholder={existing ? '저장되어 있어요. 바꾸려면 새 값을 입력하세요' : undefined} value={clientSecret} onChange={(event) => setClientSecret(event.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-domains">이메일 도메인</FieldLabel>
              <Textarea id="idp-domains" rows={2} placeholder="partner.com, example.com" spellCheck={false} value={domainsText} onChange={(event) => setDomainsText(event.target.value)} />
              <FieldDescription>허용할 도메인을 쉼표, 공백 또는 줄바꿈으로 구분해요. 비워 두면 도메인을 제한하지 않아요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-scopes">요청 범위 (Scopes)</FieldLabel>
              <Input id="idp-scopes" placeholder={defaultScopes.join(', ')} spellCheck={false} value={scopesText} onChange={(event) => setScopesText(event.target.value)} />
            </Field>
            <Field orientation="horizontal">
              <FieldContent><FieldLabel htmlFor="idp-link">이메일 자동 연결</FieldLabel><FieldDescription>이메일이 같은 기존 계정에 연결해요. 관리자 계정은 보안을 위해 자동 연결되지 않아요.</FieldDescription></FieldContent>
              <Switch id="idp-link" checked={autoLinkByEmail} onCheckedChange={setAutoLinkByEmail} />
            </Field>
            <Field orientation="horizontal">
              <FieldContent><FieldLabel htmlFor="idp-jit">첫 로그인 계정 생성</FieldLabel><FieldDescription>처음 로그인한 사용자에게 계정이 없으면 새로 만들어요.</FieldDescription></FieldContent>
              <Switch id="idp-jit" checked={jitProvisioning} onCheckedChange={setJitProvisioning} />
            </Field>
            <Field orientation="horizontal">
              <FieldContent><FieldLabel htmlFor="idp-enabled">외부 IdP 활성화</FieldLabel><FieldDescription>켜면 이 제공자로 로그인할 수 있어요.</FieldDescription></FieldContent>
              <Switch id="idp-enabled" checked={enabled} onCheckedChange={setEnabled} />
            </Field>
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
