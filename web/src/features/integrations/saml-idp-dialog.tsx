import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { apiFetch } from '@/lib/api'
import { slugify } from '@/lib/integrations'
import { AddressPreview, AreaField, FormDialog, SwitchField, TextField } from './connection-parts'
import { errorText, samlProviderBody, type Failure, type SamlProviderDraft } from './connection-rules'
import { samlProviderAddresses } from './sign-in-providers'

export type SamlIdp = {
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
const KNOWN = {
  'Invalid input': '제공자를 저장하지 못했어요. 서명 인증서가 기간이 지나지 않은 2048비트 이상 RSA 인증서인지, 주소가 맞는지 확인해 주세요.',
  'Provider already exists': '이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.',
  'Provider changed': '그사이 다른 사람이 설정을 바꿨어요. 창을 닫고 다시 열어 주세요.',
}

export function SamlProviderDialog({ existing, taken, onClose, onSaved }: { existing?: SamlIdp; taken: string[]; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [draft, setDraft] = useState<SamlProviderDraft>({
    slug: existing?.slug ?? '',
    name: existing?.name ?? '',
    entityId: existing?.idpEntityId ?? '',
    ssoUrl: existing?.ssoUrl ?? '',
    certificate: existing?.idpCertificate ?? '',
    domains: existing?.emailDomains.join(', ') ?? '',
    autoLinkByEmail: existing?.autoLinkByEmail ?? true,
    jitProvisioning: existing?.jitProvisioning ?? false,
    wantAssertionsSigned: existing?.wantAssertionsSigned ?? true,
    enabled: false,
  })
  const [ownSlug, setOwnSlug] = useState(false)
  const [failure, setFailure] = useState<Failure | null>(null)
  const change = (fields: Partial<SamlProviderDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const base = `${window.location.origin}/auth/federation/saml/${draft.slug || '식별자'}`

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
    const result = samlProviderBody(draft, !!existing, taken)
    setFailure(result.ok ? null : result.failure)
    if (result.ok) save.mutate(result.body)
  }

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '제공자 추가'}
      description="제공자의 메타데이터에 있는 값을 넣어 주세요."
      pending={save.isPending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={submit}
      onClose={onClose}
    >
      <TextField
        id="saml-idp-name"
        label="이름"
        description="로그인 화면의 버튼에 보여요."
        failure={failure}
        maxLength={200}
        value={draft.name}
        onChange={(name) => change({ name, ...(existing || ownSlug ? {} : { slug: slugify(name).replace(/-+$/, '') }) })}
      />
      <TextField
        id="saml-idp-slug"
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
      {existing ? null : (
        <AddressPreview items={samlProviderAddresses({ spAcsUrl: `${base}/acs`, spEntityId: `${base}/metadata`, spMetadataUrl: `${base}/metadata` }).slice(0, 2)} />
      )}
      <TextField
        id="saml-idp-entity"
        label="제공자의 Entity ID"
        description="제공자가 응답에 적는 Issuer 값과 똑같아야 해요."
        failure={failure}
        maxLength={2048}
        placeholder="https://idp.example.com/metadata"
        value={draft.entityId}
        onChange={(entityId) => change({ entityId })}
      />
      <TextField
        id="saml-idp-sso"
        label="로그인 주소 (SSO URL)"
        description="HTTP-Redirect 방식의 주소를 넣어 주세요."
        failure={failure}
        type="url"
        maxLength={2048}
        placeholder="https://idp.example.com/sso"
        value={draft.ssoUrl}
        onChange={(ssoUrl) => change({ ssoUrl })}
      />
      <AreaField
        id="saml-idp-cert"
        label="서명 인증서 (PEM)"
        description="제공자의 응답이 진짜인지 확인하는 RSA 인증서예요."
        failure={failure}
        rows={5}
        maxLength={16384}
        className="font-mono text-xs"
        placeholder="-----BEGIN CERTIFICATE-----"
        value={draft.certificate}
        onChange={(certificate) => change({ certificate })}
      />
      <AreaField
        id="saml-idp-domains"
        label="이메일 도메인"
        description="이 도메인의 이메일로만 로그인할 수 있고, 로그인 화면에 이메일을 넣으면 이 제공자로 보내요. 비워 두면 제한하지 않아요."
        failure={failure}
        placeholder="example.com, partner.com"
        value={draft.domains}
        onChange={(domains) => change({ domains })}
      />
      <SwitchField
        id="saml-idp-link"
        label="이메일이 같은 계정에 연결"
        description="처음 로그인할 때 이메일이 같은 기존 계정으로 이어 줘요. 관리자 계정은 연결하지 않아요."
        checked={draft.autoLinkByEmail}
        onChange={(autoLinkByEmail) => change({ autoLinkByEmail })}
      />
      <SwitchField
        id="saml-idp-jit"
        label="계정이 없으면 새로 만들기"
        description="꺼 두면 이 시스템에 계정이 있는 사람만 로그인할 수 있어요."
        checked={draft.jitProvisioning}
        onChange={(jitProvisioning) => change({ jitProvisioning })}
      />
      <SwitchField
        id="saml-idp-signature"
        label="어서션 서명 필수"
        description="끄면 응답 전체에만 서명한 로그인도 받아요. 서명이 아예 없으면 항상 거절해요."
        checked={draft.wantAssertionsSigned}
        onChange={(wantAssertionsSigned) => change({ wantAssertionsSigned })}
      />
      {existing ? null : (
        <SwitchField id="saml-idp-enabled" label="바로 켜기" description="켜면 로그인 화면에 바로 보여요." checked={draft.enabled} onChange={(enabled) => change({ enabled })} />
      )}
    </FormDialog>
  )
}
