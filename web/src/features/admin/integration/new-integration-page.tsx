import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { ChevronLeftIcon, ImageIcon, UploadIcon } from 'lucide-react'
import { useMemo, useRef, useState, type FormEvent } from 'react'
import { flushSync } from 'react-dom'
import { FilePicker } from '@/components/file-picker'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { byField, focusField, marked, type Problems } from '@/lib/field-problems'
import { approvalMethodStatus, CLIENT_TYPES, discoveryQuery, groupsQuery, isApprovalMethod, METHODS, parseClientType, parseMethod, protocolForMethod, slugify, type ClientType, type FieldProblem, type Method } from '@/lib/integrations'
import {
  applicationProblems,
  clientTypeOf,
  createApplication,
  CreateFailure,
  emptyApplication,
  type CreatedApplication,
  type NewApplication,
} from '@/lib/new-application'
import { retypeOidcDraft } from '@/lib/oidc-client'
import { useAdminAccess } from '@/lib/use-admin-access'
import { CreatedApplicationPage } from './created-application'
import { MethodStep } from './method-step'
import { OidcFields } from './oidc-fields'
import { AssignmentChooser, MoreSettings, Section, SettingRow } from './parts'
import { SamlFields } from './saml-fields'

const ICON_TYPES = 'image/png,image/jpeg,image/webp,image/gif,image/svg+xml'

const DEVICE_CLIENT_TYPES = [
  { value: 'native', label: '비밀키 없이 연결', description: '사람들이 설치하는 프로그램이나 TV 앱에 적합해요.' },
  { value: 'web', label: '서버에 비밀키 보관', description: '내가 관리하는 서버가 로그인 요청과 토큰 발급을 처리해요.' },
]

/** Shown to an administrator who may look at apps but not add one, when they follow a link here. */
function CreateNotAllowed() {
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

/** Adding an app: what is being connected, its settings, and what to do next. */
export function NewIntegrationPage() {
  const { can } = useAdminAccess()
  const search = useSearch({ strict: false }) as { method?: string; type?: string }
  const method = parseMethod(search.method)
  const mayCreate = can('POST', '/api/admin/applications')
  const discovery = useQuery({ ...discoveryQuery, enabled: mayCreate && (!method || isApprovalMethod(method)) })
  if (!mayCreate) return <CreateNotAllowed />
  if (isApprovalMethod(method)) {
    const unavailable = approvalMethodStatus(method, discovery.data, discovery.isError)
    if (unavailable) return (
      <Empty className="mx-auto w-full max-w-3xl">
        <EmptyHeader>
          <EmptyTitle>{METHODS.find((entry) => entry.value === method)?.title}</EmptyTitle>
          <EmptyDescription>{unavailable}</EmptyDescription>
        </EmptyHeader>
        <EmptyContent><Button asChild variant="outline"><Link to="/admin/applications/new">다른 방법 고르기</Link></Button></EmptyContent>
      </Empty>
    )
  }
  if (method) return <CreateForm key={method} method={method} type={method === 'device_code' && search.type !== 'web' ? 'native' : parseClientType(search.type)} />
  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-5">
      <div className="flex flex-col pt-3">
        <Button variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2" asChild>
          <Link to="/admin/applications">
            <ChevronLeftIcon data-icon="inline-start" />앱 목록
          </Link>
        </Button>
        <PageHeader className="pt-1" title="앱 연동 만들기" description="무엇을 연결할지 고르세요. 만든 뒤에는 방식을 바꿀 수 없어요." />
      </div>
      <MethodStep discovery={discovery.data} failed={discovery.isError} />
    </div>
  )
}

function CreateForm({ method, type }: { method: Method; type?: Exclude<ClientType, 'service'> }) {
  const { can } = useAdminAccess()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const groups = useQuery(groupsQuery)
  const form = useRef<HTMLFormElement>(null)
  const clientType = clientTypeOf(method, type)
  const { title, protocol } = METHODS.find((entry) => entry.value === method)!

  const [draft, setDraft] = useState<NewApplication>(() => emptyApplication(clientType, method))
  const [slugTouched, setSlugTouched] = useState(false)
  const [importing, setImporting] = useState(false)
  const [pending, setPending] = useState(false)
  // From the first try on, what is still wrong is worked out as the person types.
  const [tried, setTried] = useState(false)
  const [failure, setFailure] = useState<CreateFailure | null>(null)
  const [created, setCreated] = useState<CreatedApplication | null>(null)

  const found = useMemo<FieldProblem[]>(() => {
    if (!tried) return []
    const own = applicationProblems(method, clientType, draft)
    return failure?.field ? [...own, { field: failure.field, message: failure.message }] : own
  }, [tried, method, clientType, draft, failure])
  const problems = byField(found)
  const general = failure && !failure.field ? failure.message : null

  /** After a try that failed: the messages first, since a folded part may have to open, then to the field to fix. */
  const stopAt = (problem: FieldProblem | null, refused: CreateFailure | null) => {
    flushSync(() => {
      setPending(false)
      setFailure(refused)
      setTried(true)
    })
    if (problem) focusField(form.current, problem)
  }

  /** What the server refused is about the old values; typing takes it away. */
  const patch = (next: Partial<NewApplication>) => {
    setFailure(null)
    setDraft((current) => ({ ...current, ...next }))
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (pending || importing) return
    const [problem] = applicationProblems(method, clientType, draft)
    if (problem) return stopAt(problem, null)
    setFailure(null)
    setPending(true)
    try {
      const app = await createApplication(method, clientType, draft, { mayClearRules: can('DELETE', '/api/admin/app-access-policies') })
      // Nothing kept from a deleted app with the same identifier.
      queryClient.removeQueries({ queryKey: ['admin', 'application', app.slug] })
      await queryClient.invalidateQueries({ queryKey: ['admin', 'applications'] })
      setCreated(app)
    } catch (error) {
      const refused = error instanceof CreateFailure ? error : new CreateFailure('앱을 만들지 못했어요. 입력한 내용은 그대로 있어요.')
      stopAt(refused.field ? { field: refused.field, message: refused.message } : null, refused)
    }
  }

  if (created) return <CreatedApplicationPage app={created} />

  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-6">
      <div className="flex flex-col pt-3">
        <Button variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2" asChild>
          <Link to="/admin/applications/new">
            <ChevronLeftIcon data-icon="inline-start" />
            다른 방법 고르기
          </Link>
        </Button>
        <PageHeader className="pt-1" title={title} description={protocol} />
      </div>

      <form ref={form} onSubmit={submit} noValidate className="flex flex-col gap-6">
        <Section title="앱 정보">
          {method === 'bookmark' ? <LaunchUrlRow method={method} draft={draft} patch={patch} problems={problems} /> : null}
          <SettingRow title="앱 이름" description={method === 'api' ? '관리 화면에 보이는 이름이에요.' : '포털과 관리 화면에 보이는 이름이에요.'} field="name" problems={problems}>
            <Input
              id="new-app-name"
              aria-label="앱 이름"
              autoComplete="off"
              maxLength={128}
              placeholder={method === 'api' ? '정산 배치' : '사내 위키'}
              value={draft.name}
              {...marked(problems, 'name')}
              onChange={(event) => patch({ name: event.target.value, ...(slugTouched ? {} : { slug: slugify(event.target.value) }) })}
            />
          </SettingRow>
          <SettingRow title="식별자" description="주소와 설정에 쓰는 영문 이름이에요. 만든 뒤에는 바꿀 수 없어요." field="slug" problems={problems}>
            <Input
              id="new-app-slug"
              aria-label="식별자"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              className="font-mono"
              maxLength={64}
              placeholder="team-wiki"
              value={draft.slug}
              {...marked(problems, 'slug')}
              onChange={(event) => {
                setSlugTouched(event.target.value !== '')
                patch({ slug: event.target.value })
              }}
            />
          </SettingRow>
          {method === 'oidc' || method === 'wsfed' ? <LaunchUrlRow method={method} draft={draft} patch={patch} problems={problems} /> : null}
          <MoreSettings title={method === 'api' ? '설명과 분류' : '설명, 로고, 포털 표시'} fields={['description', 'categoryGroup', 'icon', ...(method === 'saml' ? ['launchUrl'] : [])]} problems={problems}>
            <SettingRow title="설명" description={method === 'api' ? '무엇에 쓰는 앱인지 적어 두세요.' : '포털의 앱 카드에 보여요.'} field="description" problems={problems}>
              <Textarea
                aria-label="설명"
                rows={2}
                maxLength={512}
                value={draft.description}
                {...marked(problems, 'description')}
                onChange={(event) => patch({ description: event.target.value })}
              />
            </SettingRow>
            <SettingRow title="분류" description={method === 'api' ? '앱 목록에서 알아보기 쉽게 붙이는 이름이에요.' : '같은 분류의 앱끼리 포털에서 묶여 보여요.'} field="categoryGroup" problems={problems}>
              <Input
                aria-label="분류"
                autoComplete="off"
                maxLength={64}
                placeholder="협업 도구"
                value={draft.categoryGroup}
                {...marked(problems, 'categoryGroup')}
                onChange={(event) => patch({ categoryGroup: event.target.value })}
              />
            </SettingRow>
            {method === 'api' ? null : (
              <>
                <SettingRow title="로고" description="PNG, JPEG, WebP, GIF, SVG 이미지, 1MB 이하예요.">
                  <LogoField icon={draft.icon} onChange={(icon) => patch({ icon })} />
                </SettingRow>
                {method === 'saml' ? <LaunchUrlRow method={method} draft={draft} patch={patch} problems={problems} /> : null}
                <SettingRow title="포털에서 숨기기" description="목록에만 나오지 않아요. 허용한 사람은 앱에서 바로 로그인할 수 있어요.">
                  <Switch aria-label="포털에서 숨기기" checked={draft.hideFromDashboard} onCheckedChange={(hideFromDashboard) => patch({ hideFromDashboard })} />
                </SettingRow>
              </>
            )}
          </MoreSettings>
        </Section>

        {method === 'bookmark' ? null : (
          <Section title="연결 설정">
            {method === 'oidc' || method === 'device_code' ? (
              <SettingRow title="앱 유형" description="만든 뒤에는 바꿀 수 없어요.">
                <RadioGroup
                  aria-label="앱 유형"
                  value={clientType}
                  onValueChange={(value) => {
                    const next = parseClientType(value)
                    patch({ oidc: retypeOidcDraft(draft.oidc, next) })
                    void navigate({ to: '/admin/applications/new', search: { method, type: next }, replace: true, resetScroll: false })
                  }}
                >
                  {(method === 'device_code' ? DEVICE_CLIENT_TYPES : CLIENT_TYPES).map((entry) => (
                    <Field key={entry.value} orientation="horizontal">
                      <RadioGroupItem id={`client-type-${entry.value}`} value={entry.value} />
                      <FieldContent>
                        <FieldLabel htmlFor={`client-type-${entry.value}`}>{entry.label}</FieldLabel>
                        <FieldDescription>{entry.description}</FieldDescription>
                      </FieldContent>
                    </Field>
                  ))}
                </RadioGroup>
              </SettingRow>
            ) : null}
            {method === 'ciba' ? (
              <SettingRow title="서버에 비밀키 보관">
                <p className="text-sm text-ink-2">로그인 요청은 서버에서 보내세요. 받은 확인 숫자는 매장 단말기나 직원이 쓰는 앱 화면에 보여 주세요.</p>
              </SettingRow>
            ) : null}
            {protocolForMethod(method) === 'oidc' ? <OidcFields type={clientType} draft={draft.oidc} onChange={(oidc) => patch({ oidc })} problems={problems} approval={isApprovalMethod(method) ? method : undefined} /> : null}
            {method === 'saml' ? (
              <SamlFields draft={draft.saml} setDraft={(saml) => patch({ saml })} pending={pending} importing={importing} setImporting={setImporting} problems={problems} />
            ) : null}
            {method === 'wsfed' ? (
              <>
                <SettingRow title="Realm" description="앱이 자신을 부르는 값(wtrealm)이에요. 만든 뒤에는 바꿀 수 없어요." field="realm" problems={problems}>
                  <Input
                    aria-label="Realm"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="urn:corp:app"
                    value={draft.wsfed.realm}
                    {...marked(problems, 'realm')}
                    onChange={(event) => patch({ wsfed: { ...draft.wsfed, realm: event.target.value } })}
                  />
                </SettingRow>
                <SettingRow title="회신 주소" description="로그인 결과를 받는 앱의 HTTPS 주소(wreply)예요." field="replyUrl" problems={problems}>
                  <Input
                    aria-label="회신 주소"
                    type="url"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="https://app.example.com/wsfed"
                    value={draft.wsfed.replyUrl}
                    {...marked(problems, 'replyUrl')}
                    onChange={(event) => patch({ wsfed: { ...draft.wsfed, replyUrl: event.target.value } })}
                  />
                </SettingRow>
              </>
            ) : null}
            {method === 'swa' ? (
              <SettingRow
                title="로그인 화면 주소"
                description="포털에서 누르면 이 화면이 열려요. 자동 로그인은 이 사이트에서만 동작하고, 브라우저에 WorkPass 확장 프로그램이 있어야 해요."
                field="swaAddress"
                problems={problems}
              >
                <Input
                  aria-label="로그인 화면 주소"
                  type="url"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="https://legacy.example.com/login"
                  value={draft.swaAddress}
                  {...marked(problems, 'swaAddress')}
                  onChange={(event) => patch({ swaAddress: event.target.value })}
                />
              </SettingRow>
            ) : null}
          </Section>
        )}

        {method === 'api' ? null : (
          <Section title="할당">
            <SettingRow title="사용할 사람" description="만든 뒤에도 바꿀 수 있어요." field="groups" problems={problems}>
              <AssignmentChooser
                choice={draft.choice}
                onChoice={(choice) => patch({ choice })}
                groups={groups.data}
                loading={groups.isPending}
                failed={groups.isError}
                selected={draft.groups}
                onSelected={(ids) => patch({ groups: ids })}
                allowLater
              />
            </SettingRow>
          </Section>
        )}

        {/* Always in reach, whatever the height of the window. */}
        <div className="sticky bottom-0 z-10 -mx-1 flex flex-wrap items-center justify-end gap-x-4 gap-y-2 border-t bg-background px-1 py-3">
          <p role="alert" className="min-w-0 flex-1 basis-52 text-[13px] text-danger-text empty:hidden">
            {general ?? (found.length ? (found.length === 1 ? '고칠 항목이 있어요.' : `고칠 항목이 ${found.length}개 있어요.`) : null)}
          </p>
          <div className="flex items-center gap-2">
            <Button asChild type="button" variant="outline">
              <Link to="/admin/applications">취소</Link>
            </Button>
            <Button type="submit" disabled={pending || importing}>
              {pending ? <Spinner data-icon="inline-start" /> : null}앱 만들기
            </Button>
          </div>
        </div>
      </form>
    </div>
  )
}

const LAUNCH: Partial<Record<Method, { title: string; description: string }>> = {
  bookmark: { title: '링크 주소', description: '포털에서 누르면 열리는 주소예요.' },
  oidc: { title: '로그인 시작 주소', description: '포털에서 누르면 열리는 주소예요. 앱이 여기서 바로 로그인을 시작해야 해요. 비워 두면 포털에서 눌러도 열리지 않아요.' },
  saml: { title: '포털에서 열 주소', description: '비워 두면 WorkPass가 로그인을 시작해서 앱으로 바로 들어가요. 대부분 비워 두면 돼요.' },
  wsfed: { title: '포털에서 열 주소', description: '앱의 첫 화면 주소예요. 비워 두면 포털에서 눌러도 열리지 않아요.' },
}

function LaunchUrlRow({ method, draft, patch, problems }: { method: Method; draft: NewApplication; patch: (next: Partial<NewApplication>) => void; problems: Problems }) {
  const { title, description } = LAUNCH[method]!
  return (
    <SettingRow title={title} description={description} field="launchUrl" problems={problems}>
      <Input
        aria-label={title}
        type="url"
        autoComplete="off"
        spellCheck={false}
        placeholder="https://"
        value={draft.launchUrl}
        {...marked(problems, 'launchUrl')}
        onChange={(event) => patch({ launchUrl: event.target.value })}
      />
    </SettingRow>
  )
}

function LogoField({ icon, onChange }: { icon: File | null; onChange: (icon: File | null) => void }) {
  const [refused, setRefused] = useState<string | null>(null)
  const [preview, setPreview] = useState<string | null>(null)
  const pick = (file: File | null) => {
    if (preview) URL.revokeObjectURL(preview)
    setPreview(file && URL.createObjectURL(file))
    onChange(file)
  }
  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex size-12 shrink-0 items-center justify-center overflow-hidden rounded-md border bg-card">
          {preview ? <img src={preview} alt="" className="size-full object-contain p-1" /> : <ImageIcon className="text-ink-3" />}
        </div>
        <FilePicker
          className="max-w-fit flex-1 basis-56"
          action={icon ? '다른 이미지 고르기' : '이미지 고르기'}
          icon={<UploadIcon data-icon="inline-start" />}
          accept={ICON_TYPES}
          fileName={icon?.name}
          invalid={Boolean(refused)}
          describedBy={refused ? 'new-app-logo-refused' : undefined}
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            const problem = !ICON_TYPES.split(',').includes(file.type) ? 'PNG, JPEG, WebP, GIF, SVG 이미지만 쓸 수 있어요.' : file.size > 1024 * 1024 ? '로고는 1MB 이하여야 해요.' : null
            setRefused(problem)
            if (!problem) pick(file)
          }}
        />
        {icon ? (
          <Button type="button" variant="outline" size="sm" className="min-h-10" onClick={() => pick(null)}>
            지우기
          </Button>
        ) : null}
      </div>
      {refused ? <p id="new-app-logo-refused" role="alert" className="text-xs text-danger-text">{refused}</p> : null}
    </>
  )
}
