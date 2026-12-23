import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { apiFetch } from '@/lib/api'
import { slugify } from '@/lib/integrations'
import { AddressPreview, AreaField, ChoiceField, FormDialog, SwitchField, TextField } from './connection-parts'
import { errorText, NEW_SECRET_NEEDED, oidcProviderBody, type Failure, type OidcProviderDraft } from './connection-rules'
import { KIND_LABELS, providerAddresses } from './sign-in-providers'
import type { ExternalIdentityProvider, ExternalIdpKind } from './types'

const providersPath = '/api/admin/identity-providers'
const GOOGLE_ISSUER = 'https://accounts.google.com'

const KINDS = (Object.keys(KIND_LABELS) as ExternalIdpKind[]).map((value) => ({ value, label: KIND_LABELS[value] }))
const ISSUER_HINTS: Record<ExternalIdpKind, { placeholder: string; description: string }> = {
  google: { placeholder: GOOGLE_ISSUER, description: 'Google은 모든 조직이 같은 주소를 써요.' },
  microsoft: { placeholder: 'https://login.microsoftonline.com/<테넌트 ID>/v2.0', description: '테넌트 ID가 들어간 v2.0 주소예요. common 주소는 쓸 수 없어요.' },
  okta: { placeholder: 'https://회사이름.okta.com', description: 'Okta 조직 주소나 사용자 지정 인가 서버의 발급자 주소예요.' },
  oidc: { placeholder: 'https://idp.example.com', description: '제공자의 /.well-known/openid-configuration에 적힌 issuer 값과 똑같아야 해요.' },
}

const KNOWN = {
  'Invalid input': '제공자를 저장하지 못했어요. 발급자 주소와 입력한 값을 다시 확인해 주세요.',
  'Provider already exists': '이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.',
  'Sealing key is not configured': '서버에 비밀키를 보관할 암호화 키(AEAD_SEALING_KEY)가 없어요. 배포 설정에 넣은 뒤 다시 시도해 주세요.',
  'A new client secret is required when changing the issuer origin': NEW_SECRET_NEEDED,
}

export function OidcProviderDialog({
  existing,
  taken,
  onClose,
  onSaved,
}: {
  existing?: ExternalIdentityProvider
  taken: string[]
  onClose: () => void
  onSaved: () => Promise<unknown>
}) {
  const [draft, setDraft] = useState<OidcProviderDraft>({
    slug: existing?.slug ?? '',
    name: existing?.name ?? '',
    kind: existing?.kind ?? 'google',
    issuer: existing?.issuer ?? GOOGLE_ISSUER,
    clientId: existing?.clientId ?? '',
    clientSecret: '',
    domains: existing?.emailDomains.join(', ') ?? '',
    scopes: (existing?.scopes ?? ['openid', 'profile', 'email']).join(' '),
    autoLinkByEmail: existing?.autoLinkByEmail ?? true,
    jitProvisioning: existing?.jitProvisioning ?? false,
    enabled: false,
  })
  const [ownSlug, setOwnSlug] = useState(false)
  const [failure, setFailure] = useState<Failure | null>(null)
  const change = (fields: Partial<OidcProviderDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const callbackUrl = existing?.callbackUrl ?? `${window.location.origin}/auth/federation/${draft.slug || '식별자'}/callback`

  const save = useMutation({
    mutationFn: (body: object) =>
      apiFetch(existing ? `${providersPath}/${encodeURIComponent(existing.slug)}` : providersPath, { method: existing ? 'PUT' : 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success(existing ? '제공자를 저장했어요.' : '제공자를 추가했어요.')
      await onSaved()
      onClose()
    },
    onError: (error) => setFailure({ message: errorText(error, '제공자를 저장하지 못했어요. 다시 시도해 주세요.', KNOWN) }),
  })

  function submit() {
    const result = oidcProviderBody(draft, existing, taken)
    setFailure(result.ok ? null : result.failure)
    if (result.ok) save.mutate(result.body)
  }

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '제공자 추가'}
      description="제공자의 관리 화면에서 앱을 등록하고 받은 값을 넣어 주세요."
      pending={save.isPending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={submit}
      onClose={onClose}
    >
      <ChoiceField
        id="idp-kind"
        label="종류"
        failure={failure}
        value={draft.kind}
        options={KINDS}
        onChange={(kind) => {
          const untouched = !draft.issuer.trim() || draft.issuer === GOOGLE_ISSUER
          change({ kind, ...(untouched && !existing ? { issuer: kind === 'google' ? GOOGLE_ISSUER : '' } : {}) })
        }}
      />
      <TextField
        id="idp-name"
        label="이름"
        description="로그인 화면의 버튼에 보여요."
        failure={failure}
        maxLength={200}
        value={draft.name}
        onChange={(name) => change({ name, ...(existing || ownSlug ? {} : { slug: slugify(name).replace(/-+$/, '') }) })}
      />
      <TextField
        id="idp-slug"
        label="식별자"
        description={existing ? '주소에 들어 있어서 바꿀 수 없어요.' : '아래 주소에 들어가요. 저장한 뒤에는 바꿀 수 없어요.'}
        failure={failure}
        maxLength={64}
        readOnly={!!existing}
        placeholder="partner"
        value={draft.slug}
        onChange={(slug) => {
          setOwnSlug(true)
          change({ slug })
        }}
      />
      {existing ? null : <AddressPreview items={providerAddresses(callbackUrl).slice(0, 1)} />}
      <TextField
        id="idp-issuer"
        label="발급자 주소 (Issuer)"
        description={ISSUER_HINTS[draft.kind].description}
        failure={failure}
        type="url"
        maxLength={2048}
        placeholder={ISSUER_HINTS[draft.kind].placeholder}
        value={draft.issuer}
        onChange={(issuer) => change({ issuer })}
      />
      <TextField id="idp-client-id" label="클라이언트 ID" failure={failure} maxLength={1024} value={draft.clientId} onChange={(clientId) => change({ clientId })} />
      <TextField
        id="idp-secret"
        label="클라이언트 비밀키"
        description={existing ? '저장되어 있어요. 바꿀 때만 새 값을 입력해 주세요.' : undefined}
        failure={failure}
        type="password"
        autoComplete="new-password"
        maxLength={4096}
        value={draft.clientSecret}
        onChange={(clientSecret) => change({ clientSecret })}
      />
      <AreaField
        id="idp-domains"
        label="이메일 도메인"
        description="이 도메인의 이메일로만 로그인할 수 있고, 로그인 화면에 이메일을 넣으면 이 제공자로 보내요. 비워 두면 제한하지 않아요."
        failure={failure}
        placeholder="example.com, partner.com"
        value={draft.domains}
        onChange={(domains) => change({ domains })}
      />
      <TextField
        id="idp-scopes"
        label="요청 범위 (Scope)"
        description="openid와 email은 항상 함께 요청해요. 제공자가 이메일과 확인된 이메일이라는 표시(email_verified)를 보내야 로그인돼요."
        failure={failure}
        value={draft.scopes}
        onChange={(scopes) => change({ scopes })}
      />
      <SwitchField
        id="idp-link"
        label="이메일이 같은 계정에 연결"
        description="처음 로그인할 때 이메일이 같은 기존 계정으로 이어 줘요. 관리자 계정은 연결하지 않아요."
        checked={draft.autoLinkByEmail}
        onChange={(autoLinkByEmail) => change({ autoLinkByEmail })}
      />
      <SwitchField
        id="idp-jit"
        label="계정이 없으면 새로 만들기"
        description={
          draft.jitProvisioning && !draft.domains.trim()
            ? '이메일 도메인이 비어 있어서, 이 제공자의 계정이 있으면 누구나 계정을 만들 수 있어요. 도메인을 정하는 것이 안전해요.'
            : '꺼 두면 이 시스템에 계정이 있는 사람만 로그인할 수 있어요.'
        }
        checked={draft.jitProvisioning}
        onChange={(jitProvisioning) => change({ jitProvisioning })}
      />
      {existing ? null : (
        <SwitchField id="idp-enabled" label="바로 켜기" description="켜면 로그인 화면에 바로 보여요." checked={draft.enabled} onChange={(enabled) => change({ enabled })} />
      )}
    </FormDialog>
  )
}
