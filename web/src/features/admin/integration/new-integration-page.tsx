import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { ChevronLeftIcon, ImageIcon, UploadIcon } from 'lucide-react'
import { useRef, useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { Spinner } from '@/components/ui/spinner'
import { Field, FieldContent, FieldDescription, FieldLabel, FieldTitle } from '@/components/ui/field'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { ApiError, apiFetch } from '@/lib/api'
import { uploadApplicationIcon } from '@/lib/application-icon'
import {
  CLIENT_TYPES,
  CLIENT_TYPE_LABELS,
  groupsQuery,
  normalizeSamlDraft,
  parseClientType,
  parseMethod,
  SAML_NAME_ID_FORMATS,
  SAML_NAME_ID_LABELS,
  SamlDraftError,
  samlDraftFromMetadata,
  samlDraftFromProvider,
  samlEncryptionMessage,
  slugify,
  type ClientType,
  type Method,
  type SamlDraft,
  type SamlNameIdFormat,
  type SamlProvider,
} from '@/lib/integrations'
import { swaOrigin as parseSwaOrigin, SwaVaultError } from '@/lib/swa-vault'
import { useAdminAccess } from '@/lib/use-admin-access'
import {
  defaultOidcDraft,
  OidcFields,
  oidcBody,
  oidcDraftProblem,
  type OidcDraft,
} from './oidc-fields'
import { AssignmentChooser, CopyField, Section, SettingRow, type AssignChoice } from './parts'

const SLUG = /^[a-z0-9][a-z0-9-]{0,63}$/

function title(method: Method, type: Exclude<ClientType, 'service'>): string {
  switch (method) {
    case 'oidc':
      return `새 ${CLIENT_TYPE_LABELS[type]} 연동`
    case 'saml':
      return '새 SAML 2.0 앱 연동'
    case 'wsfed':
      return '새 WS-Federation 앱 연동'
    case 'swa':
      return '새 SWA 앱 연동'
    case 'api':
      return '새 API 서비스 연동'
    default:
      return '새 북마크 앱'
  }
}

function explain(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    if (/[가-힣]/.test(error.message)) return error.message
    const encryption = samlEncryptionMessage(error.message)
    if (encryption) return encryption
    if (error.status === 409) return '같은 값으로 등록된 항목이 이미 있어요.'
  }
  return fallback
}

/** Shown to an administrator who may look at apps but not add one, when they follow a link here. */
export function CreateNotAllowed() {
  return (
    <Empty className="mx-auto w-full max-w-3xl">
      <EmptyHeader>
        <EmptyTitle>앱을 만들 수 있는 역할이 아니에요</EmptyTitle>
        <EmptyDescription>앱을 추가하려면 최고 관리자나 앱 관리자에게 부탁하세요.</EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <Button asChild variant="outline">
          <Link to="/admin/applications">앱 목록으로</Link>
        </Button>
      </EmptyContent>
    </Empty>
  )
}

/** The settings form for a new app of the chosen sign-in method. */
export function NewIntegrationPage() {
  const { can } = useAdminAccess()
  const search = useSearch({ strict: false }) as { method?: string; type?: string }
  const method = parseMethod(search.method)
  const type = parseClientType(search.type)
  if (!can('POST', '/api/admin/applications')) return <CreateNotAllowed />
  if (!method) {
    return (
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-4 pt-6">
        <Alert>
          <AlertDescription>로그인 방식을 먼저 고르세요.</AlertDescription>
        </Alert>
        <div>
          <Button asChild variant="outline">
            <Link to="/admin/applications">앱 목록으로</Link>
          </Button>
        </div>
      </div>
    )
  }
  return <Form key={`${method}-${type}`} method={method} type={type} />
}

/** The settings form. In the wizard the capability cards above it decide the method; the form adds the app type, description and logo. */
export function Form({
  method,
  type: initialType,
  wizard = false,
  header,
}: {
  method: Method
  type: Exclude<ClientType, 'service'>
  wizard?: boolean
  header?: ReactNode
}) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [type, setType] = useState(initialType)
  const clientType: ClientType = method === 'api' ? 'service' : type
  const logoInput = useRef<HTMLInputElement>(null)
  const [logo, setLogo] = useState<File | null>(null)
  const [description, setDescription] = useState('')
  const groups = useQuery(groupsQuery)

  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTouched, setSlugTouched] = useState(false)
  const [launchUrl, setLaunchUrl] = useState('')
  const [oidc, setOidc] = useState<OidcDraft>(() => defaultOidcDraft(clientType))
  const [saml, setSaml] = useState(() => samlDraftFromProvider())
  const [importing, setImporting] = useState(false)
  const [wsfed, setWsfed] = useState({ realm: '', replyUrl: '' })
  const [swaOrigin, setSwaOrigin] = useState('')
  const [choice, setChoice] = useState<AssignChoice>('everyone')
  const [selected, setSelected] = useState<string[]>([])
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const [created, setCreated] = useState<{ slug: string; clientId: string; secret: string | null } | null>(null)

  const usesOidc = method === 'oidc' || method === 'api'
  const showLaunch = method !== 'api'

  function validate(): string | null {
    if (!name.trim() || name.trim().length > 128) return '앱 이름은 1자에서 128자 사이여야 해요.'
    if (!SLUG.test(slug)) return '식별자는 영문 소문자, 숫자, 하이픈만 쓸 수 있고 글자나 숫자로 시작해야 해요.'
    const oidcProblem = usesOidc ? oidcDraftProblem(clientType, oidc) : null
    if (oidcProblem) return oidcProblem
    if (method === 'saml' && !saml.entityId.trim()) return '서비스 제공자의 엔티티 ID를 입력해 주세요.'
    if (method === 'wsfed' && (!wsfed.realm.trim() || !wsfed.replyUrl.trim())) return 'Realm과 회신 주소를 넣으세요.'
    if (method === 'swa') {
      try {
        parseSwaOrigin(swaOrigin)
      } catch (error) {
        if (error instanceof SwaVaultError) return error.message
        throw error
      }
    }
    if (method === 'bookmark' && !launchUrl.trim()) return '열 주소를 넣으세요.'
    if (method !== 'api' && choice === 'groups' && selected.length === 0) return '허용할 그룹을 하나 이상 고르세요.'
    return null
  }

  async function createProvider(): Promise<{ binding: string | null; rollback: () => Promise<unknown>; secret: string | null; clientId: string }> {
    if (usesOidc) {
      const result = await apiFetch<{ client: { clientId: string }; clientSecret: string | null }>('/api/admin/oidc-clients', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), applicationType: clientType, ...oidcBody(clientType, oidc) }),
      })
      const id = result.client.clientId
      return {
        binding: id,
        clientId: id,
        secret: result.clientSecret,
        rollback: () => apiFetch(`/api/admin/oidc-clients/${id}`, { method: 'DELETE' }),
      }
    }
    if (method === 'saml') {
      const result = await apiFetch<{ provider: { id: string; entityId: string } }>('/api/admin/saml-service-providers', {
        method: 'POST',
        body: JSON.stringify({
          entityId: saml.entityId.trim(),
          ...normalizeSamlDraft(saml),
          verifyCertificate: true,
        }),
      })
      return {
        binding: result.provider.entityId,
        clientId: '',
        secret: null,
        rollback: () => apiFetch(`/api/admin/saml-service-providers/${result.provider.id}`, { method: 'DELETE' }),
      }
    }
    if (method === 'wsfed') {
      const result = await apiFetch<{ party: { id: string; realm: string } }>('/api/admin/wsfed-relying-parties', {
        method: 'POST',
        body: JSON.stringify({ realm: wsfed.realm.trim(), replyUrl: wsfed.replyUrl.trim() }),
      })
      return {
        binding: result.party.realm,
        clientId: '',
        secret: null,
        rollback: () => apiFetch(`/api/admin/wsfed-relying-parties/${result.party.id}`, { method: 'DELETE' }),
      }
    }
    if (method === 'swa') {
      const result = await apiFetch<{ application: { id: string; origin: string } }>('/api/admin/swa-applications', {
        method: 'POST',
        // The registry keeps a plain identifier here; the display name lives on the app.
        body: JSON.stringify({ name: slug, origin: parseSwaOrigin(swaOrigin) }),
      })
      return {
        binding: result.application.origin,
        clientId: '',
        secret: null,
        rollback: () => apiFetch(`/api/admin/swa-applications/${result.application.id}`, { method: 'DELETE' }),
      }
    }
    return { binding: null, clientId: '', secret: null, rollback: async () => undefined }
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (method === 'saml' && importing) return
    setFailure(null)
    const problem = validate()
    if (problem) {
      setFailure(problem)
      return
    }
    setPending(true)
    let provider: Awaited<ReturnType<typeof createProvider>>
    try {
      provider = await createProvider()
    } catch (error) {
      setPending(false)
      setFailure(error instanceof SamlDraftError ? error.message : explain(error, '연동 정보를 만들지 못했어요. 입력한 주소와 값을 확인하세요.'))
      return
    }
    try {
      await apiFetch('/api/admin/applications', {
        method: 'POST',
        body: JSON.stringify({
          slug,
          name: name.trim(),
          ...(description.trim() ? { description: description.trim() } : {}),
          protocol: method === 'api' ? 'oidc' : method,
          ...(provider.binding ? { binding: provider.binding } : {}),
          ...(launchUrl.trim() && showLaunch ? { launchUrl: launchUrl.trim() } : {}),
          ...(method === 'api' ? { hideFromDashboard: true } : {}),
        }),
      })
    } catch (error) {
      // Nothing may be left behind that no app points at.
      await provider.rollback().catch(() => undefined)
      setPending(false)
      setFailure(
        error instanceof ApiError && error.status === 409
          ? '같은 식별자의 앱이 이미 있어요. 식별자를 바꾸세요.'
          : explain(error, '앱을 만들지 못했어요.'),
      )
      return
    }

    if (logo) {
      await uploadApplicationIcon(slug, logo).catch(() => toast.warning('앱은 만들었지만 로고를 올리지 못했어요. 상세 화면에서 다시 올려 보세요.'))
    }

    let enabled = false
    if (choice !== 'later') {
      try {
        if (choice === 'groups') {
          await apiFetch(`/api/admin/applications/${slug}/assignment`, {
            method: 'PUT',
            body: JSON.stringify({ mode: 'groups', groups: selected }),
          })
        }
        await apiFetch(`/api/admin/applications/${slug}/enable`, { method: 'POST' })
        enabled = true
      } catch (error) {
        toast.warning(`앱은 만들었지만 켜지 못했어요. ${explain(error, '상세 화면에서 다시 켜 보세요.')}`)
      }
    }
    await queryClient.invalidateQueries({ queryKey: ['admin', 'applications'] })
    setPending(false)
    toast.success(enabled ? '앱을 만들고 켰어요.' : '앱을 만들었어요.')
    if (provider.secret) setCreated({ slug, clientId: provider.clientId, secret: provider.secret })
    else void navigate({ to: '/admin/applications/$slug', params: { slug } })
  }

  const onName = (value: string) => {
    setName(value)
    if (!slugTouched) setSlug(slugify(value))
  }

  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-8">
      <div className="flex flex-col gap-2 pt-6">
        <Button variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2" asChild>
          <Link to="/admin/applications">
            <ChevronLeftIcon data-icon="inline-start" />앱 목록
          </Link>
        </Button>
        <PageHeader className="pt-0" title={wizard ? '통합 마법사' : title(method, type)} />
      </div>
      {header}

      <form onSubmit={submit} noValidate className="flex flex-col gap-6">
        <Section title="일반 설정">
          <SettingRow title="앱 이름" description="포털과 관리 화면에 보이는 이름이에요.">
            <Input id="new-app-name" aria-label="앱 이름" autoComplete="off" maxLength={128} placeholder="내 웹 앱" value={name} onChange={(event) => onName(event.target.value)} />
          </SettingRow>
          <SettingRow title="식별자" description="주소와 설정에 쓰이는 이름이에요. 만든 뒤에는 바꿀 수 없어요.">
            <Input
              id="new-app-slug"
              aria-label="식별자"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              className="font-mono"
              maxLength={64}
              placeholder="my-web-app"
              value={slug}
              onChange={(event) => {
                setSlugTouched(true)
                setSlug(event.target.value)
              }}
            />
          </SettingRow>
          <SettingRow title="설명" description="포털 앱 카드에 보여요. 선택 사항이에요.">
            <Textarea id="new-app-description" aria-label="설명" rows={2} maxLength={512} value={description} onChange={(event) => setDescription(event.target.value)} />
          </SettingRow>
          {method !== 'api' ? (
            <SettingRow title="로고" description="PNG, JPEG, WebP, GIF, SVG, 1MB 이하예요. 선택 사항이에요.">
              <div className="flex items-center gap-3">
                <div className="flex size-12 shrink-0 items-center justify-center overflow-hidden rounded-md border bg-card">
                  {logo ? <img src={URL.createObjectURL(logo)} alt="" className="size-full object-contain p-1" /> : <ImageIcon className="text-ink-3" />}
                </div>
                <input
                  ref={logoInput}
                  type="file"
                  hidden
                  accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
                  aria-label="로고 파일"
                  onChange={(event) => {
                    const file = event.target.files?.[0] ?? null
                    event.target.value = ''
                    if (file && file.size > 1024 * 1024) setFailure('로고는 1MB 이하여야 해요.')
                    else setLogo(file)
                  }}
                />
                <Button type="button" variant="outline" size="sm" onClick={() => logoInput.current?.click()}>
                  <UploadIcon data-icon="inline-start" />
                  {logo ? '다른 이미지 고르기' : '이미지 고르기'}
                </Button>
                {logo ? (
                  <Button type="button" variant="outline" size="sm" onClick={() => setLogo(null)}>
                    지우기
                  </Button>
                ) : null}
              </div>
            </SettingRow>
          ) : null}
          {showLaunch ? (
            <SettingRow
              title={method === 'oidc' ? '로그인 시작 주소' : '실행 주소'}
              description={
                method === 'bookmark'
                  ? '포털에서 이 앱을 누르면 열리는 주소예요.'
                  : method === 'oidc'
                    ? '포털에서 이 앱을 누르면 이 주소로 이동하며, 발급자(iss) 값이 함께 붙어요. 앱이 이 주소에서 로그인 요청을 시작하면 비밀번호 입력 없이 바로 들어가요. 비워 두면 타일을 눌러도 아무 데도 가지 않아요.'
                    : method === 'saml'
                      ? '비워 두면 포털에서 앱 카드를 누를 때 /saml/login/{식별자} 주소로 자동 로그인을 시작해요(IdP-Initiated SSO).'
                      : '포털에서 이 앱을 누르면 열리는 주소예요. 선택 사항이에요.'
              }
            >
              <Input id="new-app-launch" aria-label={method === 'oidc' ? '로그인 시작 주소' : '실행 주소'} type="url" autoComplete="off" spellCheck={false} placeholder="https://" value={launchUrl} onChange={(event) => setLaunchUrl(event.target.value)} />
            </SettingRow>
          ) : null}
        </Section>

        {usesOidc ? (
          <Section title="클라이언트 설정">
            {wizard && method === 'oidc' ? (
              <SettingRow title="앱 유형" description="유형에 맞게 설정 항목이 정해져요.">
                <RadioGroup
                  value={type}
                  onValueChange={(value) => {
                    setType(value as typeof type)
                    setOidc(defaultOidcDraft(value as ClientType))
                  }}
                >
                  {CLIENT_TYPES.map((entry) => (
                    <FieldLabel key={entry.value} htmlFor={`wizard-type-${entry.value}`}>
                      <Field orientation="horizontal">
                        <RadioGroupItem id={`wizard-type-${entry.value}`} value={entry.value} />
                        <FieldContent>
                          <FieldTitle>{entry.label}</FieldTitle>
                          <FieldDescription>{entry.description}</FieldDescription>
                        </FieldContent>
                      </Field>
                    </FieldLabel>
                  ))}
                </RadioGroup>
              </SettingRow>
            ) : null}
            <OidcFields type={clientType} draft={oidc} onChange={setOidc} />
          </Section>
        ) : null}

        {method === 'saml' ? (
          <Section title="SAML 설정">
            <SamlFields draft={saml} setDraft={setSaml} pending={pending} importing={importing} setImporting={setImporting} />
          </Section>
        ) : null}

        {method === 'wsfed' ? (
          <Section title="WS-Federation 설정">
            <SettingRow title="Realm" description="앱이 자신을 부르는 식별 값(wtrealm)이에요.">
              <Input id="wsfed-realm" aria-label="Realm" autoComplete="off" spellCheck={false} placeholder="urn:corp:app" value={wsfed.realm} onChange={(event) => setWsfed({ ...wsfed, realm: event.target.value })} />
            </SettingRow>
            <SettingRow title="회신 주소" description="로그인 결과 토큰을 돌려보낼 주소예요. https여야 해요.">
              <Input id="wsfed-reply" aria-label="회신 주소" autoComplete="off" spellCheck={false} placeholder="https://app.example.com/wsfed" value={wsfed.replyUrl} onChange={(event) => setWsfed({ ...wsfed, replyUrl: event.target.value })} />
            </SettingRow>
          </Section>
        ) : null}

        {method === 'swa' ? (
          <Section title="SWA 설정">
            <SettingRow title="사이트 주소" description="로그인 화면이 있는 사이트의 origin이에요. 이 사이트에서만 자동 로그인이 동작해요.">
              <Input id="swa-origin" aria-label="사이트 주소" autoComplete="off" spellCheck={false} placeholder="https://legacy.example.com" value={swaOrigin} onChange={(event) => setSwaOrigin(event.target.value)} />
            </SettingRow>
          </Section>
        ) : null}

        {method !== 'api' ? (
          <Section title="할당">
            <SettingRow title="접근 허용 대상" description="이 앱을 열 수 있는 사람이에요. 만든 뒤 상세 화면에서 바꿀 수 있어요.">
              <AssignmentChooser
                choice={choice}
                onChoice={setChoice}
                groups={groups.data}
                loading={groups.isPending}
                failed={groups.isError}
                selected={selected}
                onSelected={setSelected}
                allowLater
              />
            </SettingRow>
          </Section>
        ) : (
          <Alert>
            <AlertDescription>API 서비스 앱은 사용자에게 보이지 않아요. 만든 뒤 바로 켜지고, 비밀키를 한 번 보여 드려요.</AlertDescription>
          </Alert>
        )}

        {failure ? (
          <Alert variant="destructive">
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
        ) : null}
        <div className="flex items-center gap-2">
          <Button type="submit" disabled={pending || (method === 'saml' && importing)}>
            {pending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
          <Button asChild type="button" variant="outline">
            <Link to="/admin/applications">취소</Link>
          </Button>
        </div>
      </form>

      <SecretDialog
        created={created}
        onClose={() => {
          const slugDone = created?.slug
          setCreated(null)
          if (slugDone) void navigate({ to: '/admin/applications/$slug', params: { slug: slugDone } })
        }}
      />
    </div>
  )
}

export function SamlFields({
  draft,
  setDraft,
  pending,
  importing,
  setImporting,
  editing = false,
}: {
  draft: SamlDraft
  setDraft: (draft: SamlDraft) => void
  pending: boolean
  importing: boolean
  setImporting: (importing: boolean) => void
  editing?: boolean
}) {
  const fileInput = useRef<HTMLInputElement>(null)
  const [xml, setXml] = useState('')
  const disabled = pending || importing

  async function importMetadata(source: string | File) {
    setImporting(true)
    try {
      const xml = typeof source === 'string' ? source : await source.text()
      const result = await apiFetch<SamlProvider>('/api/admin/saml/parse-metadata', {
        method: 'POST',
        body: JSON.stringify({ xml }),
      })
      if (editing && result.entityId !== draft.entityId) {
        toast.error('메타데이터의 엔티티 ID가 이 앱과 달라요. 앱의 메타데이터를 확인해 주세요.')
        return
      }
      setDraft(samlDraftFromMetadata(result, draft))
      setXml('')
      toast.success('메타데이터에서 설정을 불러왔어요.')
    } catch (error) {
      toast.error(explain(error, '메타데이터를 읽지 못했어요.'))
    } finally {
      setImporting(false)
    }
  }

  return (
    <>
      <SettingRow title="SP 메타데이터 XML 불러오기" description="앱에서 받은 XML 파일을 선택하거나 내용을 붙여 넣으면 아래 설정을 채울 수 있어요.">
        <input
          ref={fileInput}
          type="file"
          accept=".xml,application/xml,text/xml"
          hidden
          aria-label="SP 메타데이터 XML 파일"
          disabled={disabled}
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (file) void importMetadata(file)
          }}
        />
        <Textarea
          aria-label="SP 메타데이터 XML"
          rows={3}
          spellCheck={false}
          className="max-h-48 font-mono text-xs"
          placeholder="<EntityDescriptor …>"
          value={xml}
          disabled={disabled}
          onChange={(event) => setXml(event.target.value)}
        />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => fileInput.current?.click()}>
            <UploadIcon data-icon="inline-start" />
            XML 파일 선택
          </Button>
          <Button type="button" variant="outline" size="sm" disabled={disabled || !xml.trim()} onClick={() => importMetadata(xml)}>
            붙여 넣은 XML 불러오기
          </Button>
          {importing ? <Spinner /> : null}
        </div>
      </SettingRow>
      <SettingRow title="엔티티 ID" description={editing ? '앱을 만든 뒤에는 바꿀 수 없어요.' : '서비스 제공자(앱)를 구분하는 값이에요.'}>
        {editing ? (
          <CopyField label="엔티티 ID" value={draft.entityId} />
        ) : (
          <Input
            id="saml-entity"
            aria-label="엔티티 ID"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://app.example.com/saml/metadata"
            disabled={disabled}
            value={draft.entityId}
            onChange={(event) => setDraft({ ...draft, entityId: event.target.value })}
          />
        )}
      </SettingRow>
      <SettingRow title="기본 ACS 주소" description="앱에서 로그인 결과(어서션)를 받는 HTTPS 주소예요.">
        <Input
          id="saml-acs"
          aria-label="기본 ACS 주소"
          type="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://app.example.com/saml/acs"
          disabled={disabled}
          value={draft.acsUrl}
          onChange={(event) => setDraft({ ...draft, acsUrl: event.target.value })}
        />
      </SettingRow>
      <SettingRow title="추가 ACS 주소" description="로그인 결과를 받는 다른 HTTPS 주소가 있다면 한 줄에 하나씩 최대 9개까지 입력할 수 있어요.">
        <Textarea
          aria-label="추가 ACS 주소"
          rows={3}
          spellCheck={false}
          placeholder="https://app.example.com/saml/acs/2"
          disabled={disabled}
          value={draft.extraAcsUrls}
          onChange={(event) => setDraft({ ...draft, extraAcsUrls: event.target.value })}
        />
      </SettingRow>
      <SettingRow title="로그아웃 주소" description="앱이 통합 로그아웃(SLO)을 지원하면 입력해 주세요. 선택 사항이에요.">
        <Input
          aria-label="로그아웃 주소"
          type="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://app.example.com/saml/slo"
          disabled={disabled}
          value={draft.sloUrl}
          onChange={(event) => setDraft({ ...draft, sloUrl: event.target.value })}
        />
      </SettingRow>
      <SettingRow title="NameID 형식" description="앱에 보내는 사용자 식별자의 형식이에요.">
        <Select
          value={draft.nameIdFormat}
          disabled={disabled}
          onValueChange={(value) => setDraft({ ...draft, nameIdFormat: value as SamlNameIdFormat })}
        >
          <SelectTrigger aria-label="NameID 형식" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {SAML_NAME_ID_FORMATS.map((format) => (
                <SelectItem key={format} value={format}>{SAML_NAME_ID_LABELS[format]}</SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      </SettingRow>
      <SettingRow title="로그인 요청 서명 확인" description="켜면 앱이 서명한 로그인 요청만 받아요. 끄면 서명 없는 요청도 허용해요.">
        <Switch
          aria-label="로그인 요청 서명 확인"
          disabled={disabled}
          checked={draft.wantAuthnRequestsSigned}
          onCheckedChange={(checked) => setDraft({ ...draft, wantAuthnRequestsSigned: checked })}
        />
      </SettingRow>
      <SettingRow
        title="서명 인증서"
        description={draft.wantAuthnRequestsSigned ? '로그인 요청 서명을 확인하려면 앱의 RSA 인증서(PEM)가 필요해요.' : '앱의 RSA 인증서(PEM)예요. 선택 사항이에요.'}
      >
        <Textarea
          id="saml-cert"
          aria-label="서명 인증서"
          required={draft.wantAuthnRequestsSigned}
          rows={6}
          spellCheck={false}
          className="max-h-64 font-mono text-xs"
          placeholder={'-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----'}
          disabled={disabled}
          value={draft.certificate}
          onChange={(event) => setDraft({ ...draft, certificate: event.target.value })}
        />
      </SettingRow>
      {/* A server that cannot keep these settings does not send them for an existing app. */}
      {editing && draft.encryptAssertions === undefined ? null : (
        <SettingRow
          title="로그인 응답 암호화"
          description="응답(어서션)에 담긴 사용자 정보를 앱만 읽을 수 있게 암호화해요. 앱이 AES-256-GCM과 RSA-OAEP(SHA-256)로 암호화한 응답을 풀 수 있을 때만 켜세요."
        >
          <Switch
            aria-label="로그인 응답 암호화"
            disabled={disabled}
            checked={draft.encryptAssertions === true}
            onCheckedChange={(checked) => setDraft({ ...draft, encryptAssertions: checked })}
          />
          {draft.encryptAssertions || draft.encryptionCertificate?.trim() ? (
            <Field>
              <FieldLabel htmlFor="saml-encryption-cert">암호화 인증서</FieldLabel>
              <Textarea
                id="saml-encryption-cert"
                required={draft.encryptAssertions === true}
                rows={6}
                spellCheck={false}
                className="max-h-64 font-mono text-xs"
                placeholder={'-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----'}
                disabled={disabled}
                value={draft.encryptionCertificate ?? ''}
                onChange={(event) => setDraft({ ...draft, encryptionCertificate: event.target.value })}
              />
              <FieldDescription>
                앱이 암호화용으로 준 RSA 인증서(PEM)예요. 서명 인증서와 다를 수 있고, 메타데이터를 불러와도 자동으로 채워지지 않아요.
              </FieldDescription>
            </Field>
          ) : null}
        </SettingRow>
      )}
      {!editing ? (
        <p className="py-4 text-[13px] text-ink-2">이 시스템의 메타데이터 주소와 로그인 주소는 앱을 만든 뒤 상세 화면에 나와요.</p>
      ) : null}
    </>
  )
}

/** The client secret, shown once. */
export function SecretDialog({
  created,
  onClose,
}: {
  created: { clientId: string; secret: string | null } | null
  onClose: () => void
}) {
  return (
    <Dialog open={created !== null && created.secret !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>클라이언트 비밀키를 저장하세요</DialogTitle>
          <DialogDescription>이 키는 지금만 볼 수 있어요. 닫으면 다시 볼 수 없고, 잃어버리면 새로 발급해야 해요.</DialogDescription>
        </DialogHeader>
        {created ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <span className="text-sm font-medium text-ink">클라이언트 ID</span>
              <CopyField label="클라이언트 ID" value={created.clientId} />
            </div>
            <div className="flex flex-col gap-1.5">
              <span className="text-sm font-medium text-ink">클라이언트 비밀키</span>
              <CopyField label="클라이언트 비밀키" value={created.secret ?? ''} />
            </div>
          </div>
        ) : null}
        <DialogFooter>
          <Button onClick={onClose}>저장했어요</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
