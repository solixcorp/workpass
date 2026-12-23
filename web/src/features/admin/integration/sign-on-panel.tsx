import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ExternalLinkIcon, PencilIcon, RefreshCwIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import {
  CLIENT_TYPE_LABELS,
  discoveryQuery,
  GRANT_LABELS,
  integrationKey,
  integrationQuery,
  normalizeSamlDraft,
  SAML_NAME_ID_LABELS,
  samlEncryptionMessage,
  SamlDraftError,
  samlDraftFromProvider,
  type Integration,
  type OidcClient,
  type SamlProvider,
} from '@/lib/integrations'
import { useAdminAccess } from '@/lib/use-admin-access'
import {
  draftFromClient,
  OidcFields,
  oidcBody,
  oidcDraftProblem,
  type OidcDraft,
} from './oidc-fields'
import { SamlFields, SecretDialog } from './new-integration-page'
import { CopyField, Section, SettingRow } from './parts'
import { OidcSecuritySection } from './oidc-security-section'
import { SamlAttributesPanel } from './saml-attributes-panel'
import { SwaVaultSection } from './swa-vault-section'

function explain(error: unknown, fallback: string) {
  return error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : fallback
}

const SCOPE_LABELS: Record<string, string> = {
  openid: '기본 신원 정보',
  profile: '프로필',
  email: '이메일',
  phone: '전화번호',
  groups: '그룹',
  offline_access: '오래 유지되는 접근(리프레시 토큰)',
}

function ValueList({ values, empty = '없음' }: { values: string[]; empty?: string }) {
  if (values.length === 0) return <span className="text-sm text-ink-2">{empty}</span>
  return (
    <ul className="flex flex-col gap-1 rounded-md bg-tint px-3 py-2">
      {values.map((value) => (
        <li key={value} className="break-all font-mono text-[13px] text-ink">
          {value}
        </li>
      ))}
    </ul>
  )
}

/** The protocol settings of one app: what the app needs to connect, and what this system gives it. */
export function SignOnPanel({ slug, name, protocol, builtIn }: { slug: string; name: string; protocol: string; builtIn: boolean }) {
  const { can } = useAdminAccess()
  const { data, isPending, error } = useQuery(integrationQuery(slug))
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>연동 정보를 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  if (isPending) return <Skeleton className="h-64 rounded-lg" />
  if (protocol === 'oidc' && data.oidc) return <OidcPanel slug={slug} client={data.oidc} builtIn={builtIn} />
  if (protocol === 'saml') return <SamlPanel slug={slug} data={data} />
  if (protocol === 'wsfed') return <WsfedPanel slug={slug} data={data} />
  if (protocol === 'swa') {
    return (
      <div className="flex flex-col gap-6">
        <Section title="SWA 설정">
          <SettingRow title="사이트 주소" description="이 사이트에서만 자동 로그인이 동작해요.">
            {data.swa ? <CopyField label="사이트 주소" value={data.swa.origin} /> : <span className="text-sm text-ink-2">등록 정보를 찾을 수 없어요.</span>}
          </SettingRow>
        </Section>
        {data.swa && can('GET', '/api/admin/swa-applications') ? <SwaVaultSection slug={slug} origin={data.swa.origin} /> : null}
      </div>
    )
  }
  return (
    <Section title="로그인 방식">
      <SettingRow title={name} description="이 앱은 로그인 연동 없이 링크만 보여 줘요.">
        <span className="text-sm text-ink-2">연동 설정이 없어요.</span>
      </SettingRow>
    </Section>
  )
}

function OidcPanel({ slug, client, builtIn }: { slug: string; client: OidcClient; builtIn: boolean }) {
  const queryClient = useQueryClient()
  const { can } = useAdminAccess()
  // WorkPass signs its own users in with the built-in client: the server refuses changes to it.
  const editable = !builtIn && can('PATCH', `/api/admin/oidc-clients/${client.clientId}`)
  const discovery = useQuery(discoveryQuery)
  const [editing, setEditing] = useState(false)
  const [confirmRotate, setConfirmRotate] = useState(false)
  const [rotated, setRotated] = useState<string | null>(null)

  const rotate = useMutation({
    mutationFn: () => apiFetch<{ clientSecret: string }>(`/api/admin/oidc-clients/${client.clientId}/rotate-secret`, { method: 'POST' }),
    onSuccess: (result) => {
      setConfirmRotate(false)
      setRotated(result.clientSecret)
    },
    onError: (cause: unknown) => toast.error(explain(cause, '비밀키를 새로 발급하지 못했어요.')),
  })

  const d = discovery.data
  const oidcIss = d?.issuer ?? `${window.location.origin}/api/auth`
  const endpoints: Array<[string, string | undefined]> = [
    ['발급자(Issuer)', oidcIss],
    ['인증 엔드포인트', d?.authorization_endpoint],
    ['로그인 요청 등록 엔드포인트(PAR)', d?.pushed_authorization_request_endpoint],
    ['토큰 엔드포인트', d?.token_endpoint],
    ['사용자 정보 엔드포인트', d?.userinfo_endpoint],
    ['공개 키(JWKS)', d?.jwks_uri],
    ['로그아웃 엔드포인트', d?.end_session_endpoint],
  ]

  return (
    <div className="flex flex-col gap-6">
      <Section title="클라이언트 자격 증명">
        <SettingRow title="클라이언트 ID" description="앱이 이 시스템에 자신을 알리는 값이에요.">
          <CopyField label="클라이언트 ID" value={client.clientId} />
        </SettingRow>
        <SettingRow
          title="클라이언트 비밀키"
          description={client.confidential ? '서버가 토큰을 받을 때 쓰는 키예요. 저장된 값은 다시 볼 수 없어요.' : undefined}
        >
          {client.confidential ? (
            editable ? (
              <div>
                <Button variant="outline" size="sm" onClick={() => setConfirmRotate(true)}>
                  <RefreshCwIcon data-icon="inline-start" />
                  새로 발급
                </Button>
              </div>
            ) : (
              <span className="text-sm text-ink-2">저장되어 있어요.</span>
            )
          ) : (
            <span className="text-sm text-ink-2">공개 클라이언트라서 비밀키가 없어요. PKCE로 보호해요.</span>
          )}
        </SettingRow>
      </Section>

      <Section title="클라이언트 설정">
        <SettingRow title="앱 유형">
          <div className="flex items-center gap-2">
            <Badge variant="outline">{CLIENT_TYPE_LABELS[client.applicationType]}</Badge>
            {editable ? (
              <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
                <PencilIcon data-icon="inline-start" />
                편집
              </Button>
            ) : null}
          </div>
        </SettingRow>
        <SettingRow title="부여 방식">
          <div className="flex flex-wrap gap-1.5">
            {client.grants.map((grant) => (
              <Badge key={grant} variant="secondary">
                {GRANT_LABELS[grant].label}
              </Badge>
            ))}
          </div>
        </SettingRow>
        <SettingRow title="토큰 보호">
          <div className="flex flex-wrap gap-1.5">
            {client.applicationType !== 'service' ? <Badge variant="secondary">PKCE {client.requirePkce ? '필수' : '선택'}</Badge> : null}
            <Badge variant="secondary">DPoP {client.dpop ? '필수' : '사용 안 함'}</Badge>
          </div>
        </SettingRow>
        {client.applicationType === 'service' ? (
          <SettingRow title="범위">
            <ValueList values={client.scopes} />
          </SettingRow>
        ) : (
          <>
            <SettingRow title="로그인 리다이렉트 주소">
              <ValueList values={client.redirectUris} />
            </SettingRow>
            <SettingRow title="로그아웃 리다이렉트 주소">
              <ValueList values={client.postLogoutRedirectUris} />
            </SettingRow>
            <SettingRow title="받을 수 있는 정보">
              <div className="flex flex-wrap gap-1.5">
                {client.scopes.map((scope) => (
                  <Badge key={scope} variant="secondary" className="h-auto max-w-full whitespace-normal py-0.5 text-left">
                    {SCOPE_LABELS[scope] ?? scope}
                  </Badge>
                ))}
              </div>
            </SettingRow>
          </>
        )}
      </Section>

      {!builtIn && can('GET', `/api/admin/oauth-client-security/${client.clientId}`) ? (
        <OidcSecuritySection client={client} editable={can('PUT', `/api/admin/oauth-client-security/${client.clientId}`)} />
      ) : null}

      <Section title="앱에 알려 줄 주소">
        {discovery.isPending ? (
          <div className="py-5">
            <Skeleton className="h-24 rounded-md" />
          </div>
        ) : (
          endpoints
            .filter(([, value]) => value)
            .map(([label, value]) => (
              <SettingRow key={label} title={label}>
                <CopyField label={label} value={value!} />
              </SettingRow>
            ))
        )}
        <SettingRow title="디스커버리 문서" description="대부분의 라이브러리는 이 주소 하나로 위 값을 자동으로 읽어요.">
          <CopyField label="디스커버리 문서" value={`${oidcIss}/.well-known/openid-configuration`} />
        </SettingRow>
      </Section>

      <OidcEditDialog
        open={editing}
        onOpenChange={setEditing}
        slug={slug}
        client={client}
        onSaved={() => queryClient.invalidateQueries({ queryKey: integrationKey(slug) })}
      />

      <AlertDialog open={confirmRotate} onOpenChange={(open) => !rotate.isPending && setConfirmRotate(open)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>비밀키를 새로 발급할까요?</AlertDialogTitle>
            <AlertDialogDescription>이전 비밀키는 바로 쓸 수 없게 돼요. 앱에 새 키를 넣을 때까지 이 앱의 토큰 요청이 실패해요.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={rotate.isPending}>취소</AlertDialogCancel>
            <AlertDialogAction
              disabled={rotate.isPending}
              onClick={(event) => {
                event.preventDefault()
                rotate.mutate()
              }}
            >
              {rotate.isPending ? <Spinner data-icon="inline-start" /> : null}
              새로 발급
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <SecretDialog created={rotated ? { clientId: client.clientId, secret: rotated } : null} onClose={() => setRotated(null)} />
    </div>
  )
}

function OidcEditDialog({
  open,
  onOpenChange,
  slug,
  client,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  slug: string
  client: OidcClient
  onSaved: () => unknown
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-3xl">
        {open ? <OidcEditForm key={client.clientId} slug={slug} client={client} onClose={() => onOpenChange(false)} onSaved={onSaved} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function OidcEditForm({
  client,
  onClose,
  onSaved,
}: {
  slug: string
  client: OidcClient
  onClose: () => void
  onSaved: () => unknown
}) {
  const [draft, setDraft] = useState<OidcDraft>(() => draftFromClient(client))
  const [failure, setFailure] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: () =>
      apiFetch(`/api/admin/oidc-clients/${client.clientId}`, {
        method: 'PATCH',
        body: JSON.stringify(oidcBody(client.applicationType, draft)),
      }),
    onSuccess: async () => {
      toast.success('클라이언트 설정을 저장했어요.')
      await onSaved()
      onClose()
    },
    onError: (cause: unknown) => setFailure(explain(cause, '저장하지 못했어요.')),
  })
  return (
    <>
      <DialogHeader>
        <DialogTitle>클라이언트 설정 편집</DialogTitle>
        <DialogDescription>{CLIENT_TYPE_LABELS[client.applicationType]}의 유형은 바꿀 수 없어요.</DialogDescription>
      </DialogHeader>
      <div className="divide-y">
        <OidcFields type={client.applicationType} draft={draft} onChange={setDraft} />
      </div>
      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      <DialogFooter>
        <Button variant="outline" onClick={onClose} disabled={save.isPending}>
          취소
        </Button>
        <Button
          disabled={save.isPending}
          onClick={() => {
            const problem = oidcDraftProblem(client.applicationType, draft)
            if (problem) setFailure(problem)
            else {
              setFailure(null)
              save.mutate()
            }
          }}
        >
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
    </>
  )
}

function SamlPanel({ slug, data }: { slug: string; data: Integration }) {
  const queryClient = useQueryClient()
  const { can } = useAdminAccess()
  const editable = can('PUT', `/api/admin/applications/${slug}/integration`)
  const [editing, setEditing] = useState(false)
  const saml = data.saml
  const endpoints = data.endpoints ?? {}
  return (
    <div className="flex flex-col gap-6">
      <Section title="이 시스템의 정보 (앱에 입력)">
        <SettingRow title="메타데이터 주소" description="앱이 지원하면 이 주소 하나로 아래 값을 모두 읽어요.">
          <CopyField label="메타데이터 주소" value={endpoints.metadata ?? ''} />
          <div>
            <Button asChild variant="outline" size="sm">
              <a href={endpoints.metadata} target="_blank" rel="noreferrer">
                <ExternalLinkIcon data-icon="inline-start" />
                메타데이터 열기
              </a>
            </Button>
          </div>
        </SettingRow>
        <SettingRow title="로그인 주소 (SSO)">
          <CopyField label="로그인 주소 (SSO)" value={endpoints.sso ?? ''} />
        </SettingRow>
        {endpoints.slo ? (
          <SettingRow title="로그아웃 주소 (SLO)">
            <CopyField label="로그아웃 주소 (SLO)" value={endpoints.slo} />
          </SettingRow>
        ) : null}
        {endpoints.login ? (
          <SettingRow title="포털 시작 로그인 주소" description="포털에서 이 앱의 로그인을 시작하는 주소예요.">
            <CopyField label="포털 시작 로그인 주소" value={endpoints.login} />
          </SettingRow>
        ) : null}
      </Section>
      <Section title="앱의 정보">
        {saml ? (
          <>
            <SettingRow title="엔티티 ID">
              <CopyField label="엔티티 ID" value={saml.entityId} />
            </SettingRow>
            <SettingRow title="기본 ACS 주소">
              <CopyField label="기본 ACS 주소" value={saml.acsUrl} />
            </SettingRow>
            {saml.acsUrls && saml.acsUrls.length > 1 ? (
              <SettingRow title="추가 ACS 주소">
                <ValueList values={saml.acsUrls.filter((url) => url !== saml.acsUrl)} />
              </SettingRow>
            ) : null}
            <SettingRow title="로그아웃 주소">
              {saml.sloUrl ? <CopyField label="로그아웃 주소" value={saml.sloUrl} /> : <span className="text-sm text-ink-2">없음</span>}
            </SettingRow>
            <SettingRow title="NameID 형식">
              <Badge variant="outline">{SAML_NAME_ID_LABELS[saml.nameIdFormat ?? 'emailAddress']}</Badge>
            </SettingRow>
            <SettingRow title="로그인 요청 서명 확인">
              <Badge variant="secondary">{saml.wantAuthnRequestsSigned !== false ? '요청 서명 필수' : '서명 없는 요청 허용'}</Badge>
            </SettingRow>
            <SettingRow title="서명 인증서">
              {saml.signingCertificate.trim() ? (
                <Textarea aria-label="서명 인증서" readOnly rows={4} className="max-h-48 rounded-md border-transparent bg-tint font-mono text-xs" value={saml.signingCertificate} />
              ) : (
                <span className="text-sm text-ink-2">등록된 인증서가 없어요.</span>
              )}
            </SettingRow>
            {saml.encryptAssertions !== undefined ? (
              <SettingRow title="로그인 응답 암호화" description="응답에 담긴 사용자 정보를 앱만 읽을 수 있게 암호화해요.">
                <Badge variant="secondary">{saml.encryptAssertions ? '사용' : '사용 안 함'}</Badge>
                {saml.encryptionCertificate?.trim() ? (
                  <Textarea aria-label="암호화 인증서" readOnly rows={4} className="max-h-48 rounded-md border-transparent bg-tint font-mono text-xs" value={saml.encryptionCertificate} />
                ) : null}
              </SettingRow>
            ) : null}
            {editable ? (
              <div className="py-4">
                <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
                  <PencilIcon data-icon="inline-start" />
                  앱의 정보 편집
                </Button>
              </div>
            ) : null}
          </>
        ) : (
          <SettingRow title="서비스 제공자">
            <span className="text-sm text-ink-2">등록 정보를 찾을 수 없어요.</span>
          </SettingRow>
        )}
      </Section>
      {saml ? <SamlAttributesPanel slug={slug} /> : null}
      {saml && editing ? (
        <SamlEditDialog
          slug={slug}
          provider={saml}
          onClose={() => setEditing(false)}
          onSaved={() => queryClient.invalidateQueries({ queryKey: integrationKey(slug) })}
        />
      ) : null}
    </div>
  )
}

function SamlEditDialog({
  slug,
  provider,
  onClose,
  onSaved,
}: {
  slug: string
  provider: SamlProvider
  onClose: () => void
  onSaved: () => unknown
}) {
  const [draft, setDraft] = useState(() => samlDraftFromProvider(provider))
  const [importing, setImporting] = useState(false)
  const save = useMutation({
    mutationFn: () => apiFetch(`/api/admin/applications/${slug}/integration`, {
      method: 'PUT',
      body: JSON.stringify(normalizeSamlDraft(draft)),
    }),
    onSuccess: async () => {
      toast.success('SAML 설정을 저장했어요.')
      await onSaved()
      onClose()
    },
  })
  const busy = importing || save.isPending
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>SAML 설정 편집</DialogTitle>
          <DialogDescription>앱의 메타데이터를 불러오거나 설정을 직접 수정할 수 있어요.</DialogDescription>
        </DialogHeader>
        <div className="divide-y">
          <SamlFields draft={draft} setDraft={setDraft} pending={save.isPending} importing={importing} setImporting={setImporting} editing />
        </div>
        {save.error ? (
          <Alert variant="destructive">
            <AlertDescription>
              {save.error instanceof SamlDraftError
                ? save.error.message
                : ((save.error instanceof ApiError ? samlEncryptionMessage(save.error.message) : null) ?? explain(save.error, '저장하지 못했어요.'))}
            </AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>취소</Button>
          <Button disabled={busy} onClick={() => save.mutate()}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function WsfedPanel({ slug, data }: { slug: string; data: Integration }) {
  const queryClient = useQueryClient()
  const { can } = useAdminAccess()
  const [editing, setEditing] = useState(false)
  const party = data.wsfed
  const endpoints = data.endpoints ?? {}
  return (
    <div className="flex flex-col gap-6">
      <Section title="이 시스템의 정보 (앱에 입력)">
        <SettingRow title="메타데이터 주소">
          <CopyField label="메타데이터 주소" value={endpoints.metadata ?? ''} />
        </SettingRow>
        <SettingRow title="로그인 주소">
          <CopyField label="로그인 주소" value={endpoints.signin ?? ''} />
        </SettingRow>
      </Section>
      <Section title="앱의 정보">
        {party ? (
          <>
            <SettingRow title="Realm">
              <CopyField label="Realm" value={party.realm} />
            </SettingRow>
            <SettingRow title="회신 주소">
              <CopyField label="회신 주소" value={party.replyUrl} />
              {can('PUT', `/api/admin/applications/${slug}/integration`) ? (
                <div>
                  <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
                    <PencilIcon data-icon="inline-start" />
                    편집
                  </Button>
                </div>
              ) : null}
            </SettingRow>
          </>
        ) : (
          <SettingRow title="신뢰 당사자">
            <span className="text-sm text-ink-2">등록 정보를 찾을 수 없어요.</span>
          </SettingRow>
        )}
      </Section>
      {party ? (
        <ProviderEditDialog
          open={editing}
          onOpenChange={setEditing}
          slug={slug}
          title="WS-Fed 설정 편집"
          fields={[{ key: 'replyUrl', label: '회신 주소', value: party.replyUrl }]}
          onSaved={() => queryClient.invalidateQueries({ queryKey: integrationKey(slug) })}
        />
      ) : null}
    </div>
  )
}

type EditableField = { key: string; label: string; value: string; multiline?: boolean }

function ProviderEditDialog({
  open,
  onOpenChange,
  slug,
  title,
  fields,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  slug: string
  title: string
  fields: EditableField[]
  onSaved: () => unknown
}) {
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(fields.map((field) => [field.key, field.value])))
  const [failure, setFailure] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: () => apiFetch(`/api/admin/applications/${slug}/integration`, { method: 'PUT', body: JSON.stringify(values) }),
    onSuccess: async () => {
      toast.success('저장했어요.')
      await onSaved()
      onOpenChange(false)
    },
    onError: (cause: unknown) => setFailure(explain(cause, '저장하지 못했어요.')),
  })
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (next) {
          setValues(Object.fromEntries(fields.map((field) => [field.key, field.value])))
          setFailure(null)
        }
        if (!save.isPending) onOpenChange(next)
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>식별 값(엔티티 ID, Realm)은 바꿀 수 없어요. 바꾸려면 앱을 새로 만드세요.</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-4">
          {fields.map((field) => (
            <div key={field.key} className="flex flex-col gap-1.5">
              <label htmlFor={`edit-${field.key}`} className="text-sm font-medium text-ink">
                {field.label}
              </label>
              {field.multiline ? (
                <Textarea id={`edit-${field.key}`} rows={6} spellCheck={false} className="font-mono text-xs" value={values[field.key] ?? ''} onChange={(event) => setValues({ ...values, [field.key]: event.target.value })} />
              ) : (
                <Input id={`edit-${field.key}`} autoComplete="off" spellCheck={false} value={values[field.key] ?? ''} onChange={(event) => setValues({ ...values, [field.key]: event.target.value })} />
              )}
            </div>
          ))}
        </div>
        {failure ? (
          <Alert variant="destructive">
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={save.isPending}>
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
