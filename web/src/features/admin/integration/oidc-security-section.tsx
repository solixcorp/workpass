import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PencilIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import type { OidcClient } from '@/lib/integrations'
import {
  certificateThumbprint,
  oidcSecurityBody,
  oidcSecurityDraft,
  OidcSecurityError,
  oidcSecurityOptions,
  type MtlsMethod,
  type OidcSecurityProfile,
} from '@/lib/oidc-security'
import { CopyField, Section, SettingRow } from './parts'

const MTLS_LABELS: Record<MtlsMethod, string> = {
  none: '사용 안 함',
  tls_client_auth: '인증 기관이 발급한 인증서',
  self_signed_tls_client_auth: '자체 서명 인증서',
}

/** The server answers these settings in English. */
const SERVER_MESSAGES: Record<string, string> = {
  'Subject DN is required for tls_client_auth': '인증서의 주체 이름(Subject DN)을 확인해 주세요.',
  'An SHA-256 certificate thumbprint is required for self_signed_tls_client_auth': '인증서 지문을 확인해 주세요.',
  'Invalid ID token encryption key': '암호화 공개 키를 쓸 수 없어요. 2048비트 이상의 RSA 공개 키(JWK)인지 확인해 주세요.',
}

function failureText(error: unknown): string {
  if (error instanceof OidcSecurityError) return error.message
  if (!(error instanceof ApiError)) return '저장하지 못했어요. 인터넷 연결을 확인하고 다시 시도해 주세요.'
  const description = (error.body as { error_description?: unknown } | null)?.error_description
  return (typeof description === 'string' && SERVER_MESSAGES[description]) || '저장하지 못했어요. 입력한 값을 확인해 주세요.'
}

const path = (clientId: string) => `/api/admin/oauth-client-security/${encodeURIComponent(clientId)}`

/** What this client has to prove beyond its secret, and whether its ID tokens are encrypted. */
export function OidcSecuritySection({ client, editable }: { client: OidcClient; editable: boolean }) {
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState(false)
  const key = ['admin', 'oauth-client-security', client.clientId]
  const query = useQuery({
    queryKey: key,
    queryFn: async () => (await apiFetch<{ profile: OidcSecurityProfile }>(path(client.clientId))).profile,
  })

  if (query.isPending) return client.applicationType === 'spa' ? null : <Skeleton className="h-64 rounded-lg" />
  if (query.error) {
    return (
      <Section title="추가 보안">
        <div className="py-5">
          <Alert variant="destructive">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
              추가 보안 설정을 불러오지 못했어요.
              <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
                다시 불러오기
              </Button>
            </AlertDescription>
          </Alert>
        </div>
      </Section>
    )
  }

  const profile = query.data
  const options = oidcSecurityOptions(client, profile)
  if (!Object.values(options).some(Boolean)) return null

  return (
    <Section title="추가 보안">
      {options.par ? (
        <SettingRow title="로그인 요청 먼저 등록 (PAR)" description="앱이 로그인 요청 내용을 서버에 먼저 보내, 주소창에서 내용이 보이거나 바뀌지 않게 해요.">
          <Badge variant="secondary">{profile.require_par ? '필수' : '선택'}</Badge>
        </SettingRow>
      ) : null}
      {options.mtls ? (
        <SettingRow title="인증서로 앱 확인 (mTLS)" description="등록한 인증서를 가진 서버만 이 앱으로 토큰을 받을 수 있게 해요.">
          <Badge variant="secondary">{MTLS_LABELS[profile.mtls_auth_method]}</Badge>
          {profile.mtls_subject_dn ? <CopyField label="인증서 주체 이름" value={profile.mtls_subject_dn} /> : null}
          {profile.mtls_cert_thumbprint_s256 ? <CopyField label="인증서 지문" value={profile.mtls_cert_thumbprint_s256} /> : null}
        </SettingRow>
      ) : null}
      {options.certificateBound ? (
        <SettingRow title="토큰을 인증서에 묶기" description="토큰을 받을 때 쓴 인증서가 있어야 그 토큰으로 사용자 정보를 조회할 수 있어요.">
          <Badge variant="secondary">{profile.certificate_bound_access_tokens ? '사용' : '사용 안 함'}</Badge>
        </SettingRow>
      ) : null}
      {options.encryption ? (
        <SettingRow title="ID 토큰 암호화 (JWE)" description="ID 토큰에 담긴 사용자 정보를 앱만 읽을 수 있게 암호화해요.">
          <Badge variant="secondary">{profile.id_token_encryption_jwk ? '사용' : '사용 안 함'}</Badge>
          {profile.id_token_encryption_jwk?.kid ? <CopyField label="암호화 키 ID" value={profile.id_token_encryption_jwk.kid} /> : null}
        </SettingRow>
      ) : null}
      {editable ? (
        <div className="py-4">
          <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
            <PencilIcon data-icon="inline-start" />
            추가 보안 편집
          </Button>
        </div>
      ) : null}
      {editing ? (
        <SecurityDialog
          client={client}
          profile={profile}
          options={options}
          onClose={() => setEditing(false)}
          onSaved={(saved) => queryClient.setQueryData(key, saved)}
        />
      ) : null}
    </Section>
  )
}

function SecurityDialog({
  client,
  profile,
  options,
  onClose,
  onSaved,
}: {
  client: OidcClient
  profile: OidcSecurityProfile
  options: ReturnType<typeof oidcSecurityOptions>
  onClose: () => void
  onSaved: (profile: OidcSecurityProfile) => void
}) {
  const [draft, setDraft] = useState(() => oidcSecurityDraft(profile))
  const [pem, setPem] = useState('')
  const [pemProblem, setPemProblem] = useState<string | null>(null)
  const service = client.applicationType === 'service'
  const patch = (next: Partial<typeof draft>) => setDraft((current) => ({ ...current, ...next }))

  const save = useMutation({
    mutationFn: async () =>
      (await apiFetch<{ profile: OidcSecurityProfile }>(path(client.clientId), { method: 'PUT', body: JSON.stringify(oidcSecurityBody(draft)) })).profile,
    onSuccess: (saved) => {
      toast.success('추가 보안 설정을 저장했어요.')
      onSaved(saved)
      onClose()
    },
  })

  async function readCertificate(text: string) {
    setPem(text)
    setPemProblem(null)
    if (!text.trim()) return
    try {
      const thumbprint = await certificateThumbprint(text)
      patch({ thumbprint })
    } catch (error) {
      setPemProblem(error instanceof OidcSecurityError ? error.message : '인증서를 읽지 못했어요.')
    }
  }

  const stricter =
    (draft.requirePar && !profile.require_par) ||
    (draft.mtlsMethod !== 'none' && draft.mtlsMethod !== profile.mtls_auth_method) ||
    (draft.certificateBound && !profile.certificate_bound_access_tokens) ||
    (draft.encryptIdToken && !profile.id_token_encryption_jwk)

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>추가 보안 편집</DialogTitle>
          <DialogDescription>앱이 지원하는 항목만 켜세요. 앱의 라이브러리 문서에서 괄호 안의 이름을 찾아보면 알 수 있어요.</DialogDescription>
        </DialogHeader>
        <div className="divide-y">
          {options.par ? (
            <SettingRow
              title="로그인 요청 먼저 등록 (PAR)"
              description="켜면 앱이 로그인 요청을 PAR 엔드포인트에 먼저 등록해야 해요. 등록하지 않은 요청은 거절해요."
            >
              <Switch
                aria-label="로그인 요청 먼저 등록 필수"
                disabled={save.isPending}
                checked={draft.requirePar}
                onCheckedChange={(requirePar) => patch({ requirePar })}
              />
            </SettingRow>
          ) : null}

          {options.mtls ? (
            <SettingRow
              title="인증서로 앱 확인 (mTLS)"
              description={
                <>
                  앱이 토큰을 요청할 때 클라이언트 인증서로 연결해야 해요. 비밀키도 지금처럼 함께 보내야 해요.
                  {service ? null : ' PAR 요청에는 비밀키 없이 인증서만 써요.'}
                </>
              }
            >
              <Select value={draft.mtlsMethod} disabled={save.isPending} onValueChange={(value) => patch({ mtlsMethod: value as MtlsMethod })}>
                <SelectTrigger aria-label="인증서로 앱 확인" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {(Object.keys(MTLS_LABELS) as MtlsMethod[]).map((method) => (
                      <SelectItem key={method} value={method}>
                        {MTLS_LABELS[method]}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              {draft.mtlsMethod === 'tls_client_auth' ? (
                <Field>
                  <FieldLabel htmlFor="oidc-mtls-dn">인증서 주체 이름 (Subject DN)</FieldLabel>
                  <Input
                    id="oidc-mtls-dn"
                    autoComplete="off"
                    spellCheck={false}
                    className="font-mono text-[13px]"
                    placeholder="CN=client.example.com,O=Example,C=KR"
                    disabled={save.isPending}
                    value={draft.subjectDn}
                    onChange={(event) => patch({ subjectDn: event.target.value })}
                  />
                  <FieldDescription>Cloudflare가 확인한 인증서의 이름과 순서, 띄어쓰기까지 같아야 해요.</FieldDescription>
                </Field>
              ) : null}
              {draft.mtlsMethod === 'self_signed_tls_client_auth' ? (
                <>
                  <Field data-invalid={pemProblem ? true : undefined}>
                    <FieldLabel htmlFor="oidc-mtls-pem">앱의 인증서 (PEM)</FieldLabel>
                    <Textarea
                      id="oidc-mtls-pem"
                      rows={4}
                      spellCheck={false}
                      aria-invalid={pemProblem ? true : undefined}
                      className="max-h-48 font-mono text-xs"
                      placeholder={'-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----'}
                      disabled={save.isPending}
                      value={pem}
                      onChange={(event) => void readCertificate(event.target.value)}
                    />
                    {pemProblem ? (
                      <FieldError>{pemProblem}</FieldError>
                    ) : (
                      <FieldDescription>붙여 넣으면 아래 지문을 채워요. 인증서는 저장하지 않아요.</FieldDescription>
                    )}
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="oidc-mtls-thumbprint">인증서 지문 (SHA-256)</FieldLabel>
                    <Input
                      id="oidc-mtls-thumbprint"
                      autoComplete="off"
                      spellCheck={false}
                      className="font-mono text-[13px]"
                      disabled={save.isPending}
                      value={draft.thumbprint}
                      onChange={(event) => patch({ thumbprint: event.target.value })}
                    />
                    <FieldDescription>지문을 알고 있다면 직접 넣어도 돼요. 인증서를 새로 발급하면 지문도 바꿔야 해요.</FieldDescription>
                  </Field>
                </>
              ) : null}
            </SettingRow>
          ) : null}

          {options.certificateBound ? (
            <SettingRow
              title="토큰을 인증서에 묶기"
              description="토큰이 유출돼도 인증서가 없으면 이 시스템에서 사용자 정보를 조회할 수 없어요. 다른 API는 이 확인을 하지 않아요."
            >
              <Switch
                aria-label="토큰을 인증서에 묶기"
                disabled={save.isPending}
                checked={draft.certificateBound}
                onCheckedChange={(certificateBound) => patch({ certificateBound })}
              />
              {draft.certificateBound && draft.mtlsMethod === 'none' ? (
                <p className="text-[13px] text-ink-2">위의 인증서 확인을 쓰지 않으면, 인증 기관이 발급한 인증서로 연결한 요청에만 토큰을 줘요.</p>
              ) : null}
            </SettingRow>
          ) : null}

          {options.encryption ? (
            <SettingRow
              title="ID 토큰 암호화 (JWE)"
              description="앱의 공개 키로 암호화해서, 짝이 되는 개인 키를 가진 앱만 열 수 있어요. 앱이 RSA-OAEP-256과 A256GCM을 지원해야 해요."
            >
              <Switch
                aria-label="ID 토큰 암호화"
                disabled={save.isPending}
                checked={draft.encryptIdToken}
                onCheckedChange={(encryptIdToken) => patch({ encryptIdToken })}
              />
              {draft.encryptIdToken ? (
                <Field>
                  <FieldLabel htmlFor="oidc-jwe-key">앱의 암호화 공개 키 (JWK)</FieldLabel>
                  <Textarea
                    id="oidc-jwe-key"
                    rows={6}
                    spellCheck={false}
                    className="max-h-64 font-mono text-xs"
                    placeholder={'{\n  "kty": "RSA",\n  "use": "enc",\n  "n": "…",\n  "e": "AQAB"\n}'}
                    disabled={save.isPending}
                    value={draft.encryptionJwk}
                    onChange={(event) => patch({ encryptionJwk: event.target.value })}
                  />
                  <FieldDescription>2048비트 이상의 RSA 공개 키예요. 개인 키는 넣지 마세요.</FieldDescription>
                </Field>
              ) : null}
            </SettingRow>
          ) : null}
        </div>
        {stricter ? (
          <Alert variant="warning">
            <AlertDescription>
              저장하면 바로 적용돼요. 앱이 준비되지 않았으면 이 앱의 {service ? '토큰 요청' : '로그인'}이 실패해요.
              {draft.mtlsMethod !== 'none' || draft.certificateBound
                ? ' 인증서를 쓰는 항목은 서버 앞단(Cloudflare 또는 TLS 프록시)이 클라이언트 인증서를 받도록 먼저 설정되어 있어야 해요.'
                : null}
            </AlertDescription>
          </Alert>
        ) : null}
        {save.error ? (
          <Alert variant="destructive">
            <AlertDescription>{failureText(save.error)}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>
            취소
          </Button>
          <Button disabled={save.isPending} onClick={() => save.mutate()}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
