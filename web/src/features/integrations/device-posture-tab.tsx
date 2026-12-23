import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, SearchIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { CopyButton } from '@/components/copy-button'
import { Paginator } from '@/components/paginator'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { sessionQuery } from '@/lib/queries'
import {
  OS_LABELS,
  ruleConditions,
  ruleDraft,
  ruleLetsIn,
  serverText,
  SLUG_HINT,
  slugProblem,
  suggestSlug,
  type DeviceReport,
  type OsFamily,
  type PostureRule,
  type RuleDraft,
} from './forms'
import { ConnectDialog, DeleteButton, FormFailure, ListState, SectionHeading, TURN_OFF_FIRST } from './hub-parts'
import type { ClaimPolicy, UnpolicedApp } from './types'

type Provider = { id: string; slug: string; name: string; vendor: Vendor; max_report_age_seconds: number; enabled: number }
type Report = DeviceReport & {
  device_serial: string
  provider_name: string
  os_family: OsFamily
  os_version: string
  firewall_enabled: number
}

const VENDORS = { crowdstrike: 'CrowdStrike', intune: 'Microsoft Intune', jamf: 'Jamf', kolide: 'Kolide', custom: '직접 만든 도구' } as const
type Vendor = keyof typeof VENDORS
const AGES = [
  { value: '3600', label: '1시간' },
  { value: '21600', label: '6시간' },
  { value: '86400', label: '1일' },
  { value: '259200', label: '3일' },
  { value: '604800', label: '7일' },
]
const ageLabel = (seconds: number) => AGES.find((age) => age.value === String(seconds))?.label ?? `${Math.round(seconds / 60)}분`

const providersPath = '/api/admin/device-posture-providers'
const reportsPath = '/api/admin/device-posture-reports'
const rulePathOf = (subject: string) => `/api/admin/device-posture-policies/${encodeURIComponent(subject)}`
const key = ['admin', 'integrations', 'device-posture'] as const
const ingestAddress = (slug: string) => `${window.location.origin}/posture/ingest/${slug}`
const EXAMPLE = JSON.stringify(
  {
    reports: [
      {
        deviceSerial: 'C02XK1',
        userEmail: 'user@example.com',
        osFamily: 'macos',
        osVersion: '15.2',
        managed: true,
        diskEncrypted: true,
        firewallEnabled: true,
        edrHealthy: true,
        riskScore: 10,
      },
    ],
  },
  null,
  2,
)

/** Which devices may open apps: the tools that report on them, the rule, and the last reports. */
export function DevicePostureTab() {
  const providers = useQuery({ queryKey: [...key, 'providers'], queryFn: () => apiFetch<{ providers: Provider[] }>(providersPath) })
  return (
    <div className="flex flex-col gap-10">
      <RuleSection ready={providers.isSuccess} />
      <ProviderSection query={providers} />
      <ReportSection />
    </div>
  )
}

const DEFAULT_RULE = 'global'

/** WorkPass signs people in to itself as an app too, so the rule for every app also decides who reaches this console. */
const WORKPASS_SLUG = 'workpass-dashboard'

/** The rule of one app (or of every app), or null when there is none. */
const fetchRule = (subject: string) =>
  apiFetch<{ policy: PostureRule }>(rulePathOf(subject)).then(
    (result) => result.policy,
    (error: unknown) => {
      if (error instanceof ApiError && error.status === 404) return null
      throw error
    },
  )

const fetchReports = async () => (await apiFetch<{ reports: Report[] }>(reportsPath)).reports

/** The rule for every app, or the one a single app has instead of it. */
function RuleSection({ ready }: { ready: boolean }) {
  const client = useQueryClient()
  const [subject, setSubject] = useState(DEFAULT_RULE)
  const [editing, setEditing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const ruleKey = [...key, 'rule', subject] as const
  const query = useQuery({
    queryKey: ruleKey,
    enabled: ready,
    retry: false,
    queryFn: () => fetchRule(subject),
  })
  const apps = useQuery({
    queryKey: ['admin', 'integrations', 'claims'],
    queryFn: () => apiFetch<{ policies: ClaimPolicy[]; applicationsWithoutPolicy: UnpolicedApp[] }>('/api/admin/claim-release-policies'),
    select: (data) =>
      [...data.policies, ...data.applicationsWithoutPolicy]
        .flatMap((app) => (app.applicationName ? [{ subject: app.subject, name: app.applicationName, slug: app.applicationSlug }] : []))
        .sort((a, b) => a.name.localeCompare(b.name, 'ko')),
  })
  const everyone = subject === DEFAULT_RULE
  const workpass = apps.data?.find((app) => app.slug === WORKPASS_SLUG)
  const target = everyone ? '모든 앱' : (apps.data?.find((app) => app.subject === subject)?.name ?? '이 앱')

  const session = useQuery(sessionQuery)
  const remove = useMutation({
    mutationFn: async () => {
      // Without its own rule WorkPass follows the one of every app, which may keep this administrator out.
      const next = subject === workpass?.subject ? await fetchRule(DEFAULT_RULE) : null
      if (next && !ruleLetsIn(ruleDraft(next), session.data?.user.email ?? '', await fetchReports())) return false
      await apiFetch(rulePathOf(subject), { method: 'DELETE' })
      return true
    },
    onSuccess: async (removed) => {
      setRemoving(false)
      if (!removed) {
        toast.error('지우면 모든 앱의 조건에 막혀 WorkPass에 다시 로그인할 수 없어요. 모든 앱의 조건을 먼저 바꾸세요.')
        return
      }
      toast.success('기기 조건을 지웠어요.')
      await client.invalidateQueries({ queryKey: ruleKey })
    },
    onError: (error) => {
      setRemoving(false)
      toast.error(serverText(error, '지우지 못했어요.'))
    },
  })
  const rule = query.data ?? null

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        title="앱을 열 수 있는 기기"
        description="사용자의 가장 최근 기기 보고를 이 조건과 견줘요. 앱에 따로 정한 조건이 있으면 모든 앱의 조건 대신 그것만 써요."
        action={
          <Select value={subject} onValueChange={setSubject}>
            <SelectTrigger size="sm" aria-label="조건을 적용할 앱" className="w-48">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value={DEFAULT_RULE}>모든 앱</SelectItem>
              </SelectGroup>
              {apps.data?.length ? (
                <SelectGroup>
                  <SelectLabel>앱마다 따로</SelectLabel>
                  {apps.data.map((app) => (
                    <SelectItem key={app.subject} value={app.subject}>
                      {app.name}
                    </SelectItem>
                  ))}
                </SelectGroup>
              ) : null}
            </SelectContent>
          </Select>
        }
      />
      {query.error ? (
        <Alert variant="destructive">
          <AlertDescription>기기 조건을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : query.isPending ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3 rounded-lg border px-4 py-3">
          <div className="flex min-w-0 flex-[1_1_240px] flex-col gap-2">
            {rule ? (
              <>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={rule.enforcement_mode === 'enforce' ? 'success' : 'outline'}>{rule.enforcement_mode === 'enforce' ? '맞지 않으면 막음' : '막지 않음'}</Badge>
                  {ruleConditions(rule).map((condition) => (
                    <Badge key={condition} variant="secondary">
                      {condition}
                    </Badge>
                  ))}
                </div>
                <span className="text-xs text-ink-3 tabular-nums">{formatDateTime(rule.updated_at)}에 변경됨</span>
              </>
            ) : (
              <p className="text-sm text-ink-2">{everyone ? '조건이 없어요. 어떤 기기에서든 앱을 열 수 있어요.' : `따로 정한 조건이 없어요. ${target}에는 모든 앱의 조건을 써요.`}</p>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
              {rule ? '편집' : '조건 정하기'}
            </Button>
            {rule ? <DeleteButton label={`${target} 기기 조건 삭제`} disabled={remove.isPending} onClick={() => setRemoving(true)} /> : null}
          </div>
        </div>
      )}
      {editing ? (
        <RuleDialog
          target={target}
          rule={rule}
          subject={subject}
          workpassSubject={workpass?.subject ?? null}
          onClose={() => setEditing(false)}
          onSaved={() => client.invalidateQueries({ queryKey: ruleKey })}
        />
      ) : null}
      <ConfirmDialog
        open={removing}
        title={`${target}의 기기 조건을 지울까요?`}
        description={everyone ? '지우면 따로 조건을 정한 앱을 뺀 모든 앱을 어떤 기기에서든 열 수 있어요.' : '지우면 이 앱에도 모든 앱의 조건을 써요.'}
        confirmLabel="삭제"
        pending={remove.isPending}
        onCancel={() => setRemoving(false)}
        onConfirm={() => remove.mutate()}
      />
    </section>
  )
}

const REQUIREMENTS = [
  { key: 'requireManaged', label: '회사가 관리하는 기기', description: '기기 관리 도구(MDM)에 등록된 기기만 돼요.' },
  { key: 'requireDiskEncrypted', label: '디스크 암호화', description: 'FileVault, BitLocker 같은 암호화가 켜져 있어야 해요.' },
  { key: 'requireEdrHealthy', label: '백신과 EDR 정상', description: '보안 프로그램이 문제없이 돌고 있어야 해요.' },
] as const

function RuleDialog({
  target,
  rule,
  subject,
  workpassSubject,
  onClose,
  onSaved,
}: {
  target: string
  rule: PostureRule | null
  subject: string
  workpassSubject: string | null
  onClose: () => void
  onSaved: () => Promise<unknown>
}) {
  const initial = rule ? ruleDraft(rule) : null
  const [required, setRequired] = useState({
    requireManaged: initial?.requireManaged ?? true,
    requireDiskEncrypted: initial?.requireDiskEncrypted ?? true,
    requireEdrHealthy: initial?.requireEdrHealthy ?? false,
  })
  const [systems, setSystems] = useState<OsFamily[]>(initial?.allowedOsFamilies ?? [])
  const [risk, setRisk] = useState(String(initial?.maxRiskScore ?? 50))
  // A rule that blocks also blocks everyone whose device has not reported yet, so a new one starts without blocking.
  const [mode, setMode] = useState<PostureRule['enforcement_mode']>(rule?.enforcement_mode ?? 'observe')
  const [failure, setFailure] = useState<string | null>(null)
  const session = useQuery(sessionQuery)
  const email = session.data?.user.email ?? ''

  /** Whether saving would keep this very administrator from signing in to WorkPass again. */
  async function locksMeOut(draft: RuleDraft) {
    if (draft.enforcementMode === 'observe' || (subject !== DEFAULT_RULE && subject !== workpassSubject)) return false
    // WorkPass's own rule stands in for the one of every app.
    if (subject === DEFAULT_RULE && workpassSubject && (await fetchRule(workpassSubject))) return false
    return !ruleLetsIn(draft, email, await fetchReports())
  }

  const save = useMutation({
    mutationFn: async (draft: RuleDraft) => {
      if (await locksMeOut(draft)) return false
      await apiFetch(rulePathOf(subject), { method: 'PUT', body: JSON.stringify(draft) })
      return true
    },
    onSuccess: async (saved) => {
      if (!saved) {
        setFailure(
          `${email}의 기기 보고가 없거나 조건에 맞지 않아요. 이대로 막으면 WorkPass에 다시 로그인할 수 없어 저장하지 않았어요. 이 기기의 보고를 먼저 받거나, ‘WorkPass Dashboard’에 막지 않는 조건을 따로 정하세요.`,
        )
        return
      }
      toast.success('기기 조건을 저장했어요.')
      await onSaved()
      onClose()
    },
    onError: (error) => setFailure(serverText(error, '저장하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const valid = /^\d{1,3}$/.test(risk.trim()) && Number(risk) <= 100
    setFailure(valid ? null : '위험 점수는 0부터 100까지의 정수로 적으세요.')
    if (valid) save.mutate({ ...required, allowedOsFamilies: systems, maxRiskScore: Number(risk), enforcementMode: mode })
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{target}의 기기 조건</DialogTitle>
          <DialogDescription>고른 조건을 모두 만족하는 기기에서만 앱을 열 수 있어요.</DialogDescription>
        </DialogHeader>
        <form id="rule-form" noValidate onSubmit={submit}>
          <FieldGroup>
            {REQUIREMENTS.map((requirement) => (
              <Field key={requirement.key} orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor={`rule-${requirement.key}`}>{requirement.label}</FieldLabel>
                  <FieldDescription>{requirement.description}</FieldDescription>
                </FieldContent>
                <Switch
                  id={`rule-${requirement.key}`}
                  checked={required[requirement.key]}
                  onCheckedChange={(on) => setRequired({ ...required, [requirement.key]: on })}
                />
              </Field>
            ))}
            <FieldSet>
              <FieldLegend variant="label">허용할 운영체제</FieldLegend>
              <FieldDescription>하나도 고르지 않으면 모두 허용해요.</FieldDescription>
              <div className="flex flex-wrap gap-x-5 gap-y-3">
                {(Object.keys(OS_LABELS) as OsFamily[]).map((os) => (
                  <Field key={os} orientation="horizontal" className="w-auto">
                    <Checkbox
                      id={`rule-os-${os}`}
                      checked={systems.includes(os)}
                      onCheckedChange={(on) => setSystems(on === true ? [...systems, os] : systems.filter((item) => item !== os))}
                    />
                    <FieldLabel htmlFor={`rule-os-${os}`}>{OS_LABELS[os]}</FieldLabel>
                  </Field>
                ))}
              </div>
            </FieldSet>
            <Field>
              <FieldLabel htmlFor="rule-risk">허용할 위험 점수</FieldLabel>
              <Input id="rule-risk" type="number" inputMode="numeric" min={0} max={100} className="w-28" value={risk} onChange={(event) => setRisk(event.target.value)} />
              <FieldDescription>보고된 점수가 이보다 높으면 조건에 맞지 않아요. 100이면 점수를 보지 않아요.</FieldDescription>
            </Field>
            <FieldSet>
              <FieldLegend variant="label">조건에 맞지 않을 때</FieldLegend>
              <RadioGroup value={mode} onValueChange={(value) => setMode(value as PostureRule['enforcement_mode'])}>
                <Field orientation="horizontal">
                  <RadioGroupItem id="rule-observe" value="observe" />
                  <FieldContent>
                    <FieldLabel htmlFor="rule-observe">막지 않음</FieldLabel>
                    <FieldDescription>기기 보고가 모일 때까지 조건만 정해 둬요.</FieldDescription>
                  </FieldContent>
                </Field>
                <Field orientation="horizontal">
                  <RadioGroupItem id="rule-enforce" value="enforce" />
                  <FieldContent>
                    <FieldLabel htmlFor="rule-enforce">앱을 열지 못하게 막음</FieldLabel>
                    <FieldDescription>보고가 없거나 오래된 사용자도 막혀요.</FieldDescription>
                  </FieldContent>
                </Field>
              </RadioGroup>
            </FieldSet>
          </FieldGroup>
        </form>
        {mode === 'enforce' && rule?.enforcement_mode !== 'enforce' ? (
          <Alert variant="warning">
            <AlertDescription>저장하면 바로 적용돼요. {subject === DEFAULT_RULE ? 'WorkPass 로그인도 모든 앱에 들어가서, 기기 보고가 없는 사용자는 로그인하지 못해요.' : '기기 보고가 없는 사용자는 이 앱을 열지 못해요.'} 필요한 기기가 ‘최근 기기 보고’에 모두 있는지 먼저 확인하세요.</AlertDescription>
          </Alert>
        ) : null}
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="rule-form" disabled={save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ProviderSection({ query }: { query: { data?: { providers: Provider[] }; isPending: boolean; isFetching: boolean; error: unknown; refetch: () => unknown } }) {
  const client = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [connecting, setConnecting] = useState<{ name: string; slug: string; token?: string } | null>(null)
  const [deleting, setDeleting] = useState<Provider | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey: ['admin', 'integrations'] })
  const providers = query.data?.providers ?? []

  const toggle = useMutation({
    mutationFn: (provider: Provider) => apiFetch(`${providersPath}/${provider.id}`, { method: 'PATCH', body: JSON.stringify({ enabled: !provider.enabled }) }),
    onSuccess: (_result, provider) => toast.success(provider.enabled ? `${provider.name}을(를) 껐어요. 새 보고를 받지 않아요.` : `${provider.name}을(를) 켰어요.`),
    onError: (error) => toast.error(serverText(error, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (provider: Provider) => apiFetch(`${providersPath}/${provider.id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setDeleting(null)
      toast.success('보고 도구를 삭제했어요.')
    },
    onError: (error) => {
      setDeleting(null)
      toast.error(error instanceof ApiError && error.status === 409 ? TURN_OFF_FIRST : '삭제하지 못했어요.')
    },
    onSettled: refresh,
  })
  const busy = toggle.isPending || remove.isPending

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        title="기기 상태를 보고하는 도구 (EDR, MDM)"
        description="기기 관리나 백신 도구가 기기 상태를 WorkPass로 보내게 해요."
        action={
          <Button variant="outline" size="sm" onClick={() => setCreating(true)}>
            <PlusIcon data-icon="inline-start" />
            도구 추가
          </Button>
        }
      />
      <ListState
        query={query}
        failed="보고 도구를 불러오지 못했어요."
        empty={providers.length === 0}
        emptyTitle="보고하는 도구가 없어요"
        emptyDescription="CrowdStrike, Intune, Jamf, Kolide나 직접 만든 도구를 추가할 수 있어요."
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>이름</TableHead>
              <TableHead>도구</TableHead>
              <TableHead>보고 유효 시간</TableHead>
              <TableHead className="bg-background sm:sticky sm:right-0">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {providers.map((provider) => (
              <TableRow key={provider.id}>
                <TableCell>
                  <div className="flex flex-col">
                    <span className="font-medium text-ink">{provider.name}</span>
                    <span className="font-mono text-xs text-ink-3">{provider.slug}</span>
                  </div>
                </TableCell>
                <TableCell className="text-ink-2">{VENDORS[provider.vendor]}</TableCell>
                <TableCell className="text-ink-2">{ageLabel(provider.max_report_age_seconds)}</TableCell>
                <TableCell className="bg-background sm:sticky sm:right-0">
                  <div className="flex items-center gap-1.5">
                    <Switch aria-label={`${provider.name} 사용`} checked={Boolean(provider.enabled)} disabled={busy} onCheckedChange={() => toggle.mutate(provider)} />
                    <Button variant="outline" size="sm" className="ml-1" onClick={() => setConnecting({ name: provider.name, slug: provider.slug })}>
                      연결 방법
                    </Button>
                    <DeleteButton label={`${provider.name} 삭제`} blocked={provider.enabled ? TURN_OFF_FIRST : null} disabled={busy} onClick={() => setDeleting(provider)} />
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      {creating ? (
        <ProviderDialog
          taken={providers.map((provider) => provider.slug)}
          onClose={() => setCreating(false)}
          onCreated={async (created) => {
            setCreating(false)
            setConnecting(created)
            await refresh()
          }}
        />
      ) : null}
      {connecting ? (
        <ConnectDialog
          once={Boolean(connecting.token)}
          title={`${connecting.name} 연결 방법`}
          description={
            connecting.token
              ? '토큰은 지금만 볼 수 있어요. 잃어버리면 도구를 새로 추가해야 해요.'
              : '토큰은 추가할 때 한 번만 보여 줘요. 잃어버렸다면 도구를 새로 추가하세요.'
          }
          fields={[
            ...(connecting.token ? [{ label: '보고 토큰', value: connecting.token, hint: 'Authorization: Bearer 헤더에 넣으세요.' }] : []),
            { label: '보고를 보낼 주소', value: ingestAddress(connecting.slug), hint: '도구나 중계 스크립트가 이 주소로 POST해요. 한 번에 기기 200대까지 보낼 수 있어요.' },
          ]}
          onClose={() => setConnecting(null)}
        >
          <Field>
            <div className="flex items-center justify-between gap-2">
              <FieldLabel asChild>
                <span>보고 형식</span>
              </FieldLabel>
              <CopyButton text={EXAMPLE} label="보고 형식 복사" />
            </div>
            <pre className="overflow-x-auto rounded-md bg-tint px-3 py-2.5 font-mono text-xs leading-[1.6] text-ink">{EXAMPLE}</pre>
          </Field>
        </ConnectDialog>
      ) : null}
      <ConfirmDialog
        open={deleting !== null}
        title={`${deleting?.name ?? ''}을(를) 삭제할까요?`}
        description="토큰이 못 쓰게 되고 이 도구가 보낸 기기 보고도 함께 지워져요. 기기 조건으로 막고 있다면 그 기기의 사용자는 앱을 열 수 없어요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onCancel={() => setDeleting(null)}
        onConfirm={() => deleting && remove.mutate(deleting)}
      />
    </section>
  )
}

function ProviderDialog({
  taken,
  onClose,
  onCreated,
}: {
  taken: string[]
  onClose: () => void
  onCreated: (created: { name: string; slug: string; token: string }) => Promise<unknown>
}) {
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTyped, setSlugTyped] = useState(false)
  const [vendor, setVendor] = useState<Vendor>('crowdstrike')
  const [age, setAge] = useState('86400')
  const [failure, setFailure] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      apiFetch<{ name: string; slug: string; ingestToken: string }>(providersPath, {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), slug, vendor, maxReportAgeSeconds: Number(age) }),
      }),
    onSuccess: (result) => onCreated({ name: result.name, slug: result.slug, token: result.ingestToken }),
    onError: (error) => setFailure(serverText(error, '도구를 추가하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = name.trim() ? slugProblem(slug, taken, 2) : '이름을 입력하세요.'
    setFailure(problem)
    if (!problem) create.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !create.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>보고 도구 추가</DialogTitle>
          <DialogDescription>추가하면 켜진 상태로 시작하고, 다음 화면에서 토큰을 한 번 보여 줘요.</DialogDescription>
        </DialogHeader>
        <form id="provider-form" noValidate onSubmit={submit}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="provider-vendor">도구</FieldLabel>
              <Select value={vendor} onValueChange={(value) => setVendor(value as Vendor)}>
                <SelectTrigger id="provider-vendor" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {Object.entries(VENDORS).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="provider-name">이름</FieldLabel>
              <Input
                id="provider-name"
                autoComplete="off"
                maxLength={128}
                value={name}
                onChange={(event) => {
                  setName(event.target.value)
                  if (!slugTyped) setSlug(suggestSlug(event.target.value))
                }}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="provider-slug">식별자</FieldLabel>
              <Input
                id="provider-slug"
                autoComplete="off"
                spellCheck={false}
                maxLength={63}
                placeholder="office-mdm"
                value={slug}
                onChange={(event) => {
                  setSlugTyped(true)
                  setSlug(event.target.value)
                }}
              />
              <FieldDescription>보고를 보낼 주소에 들어가요. {SLUG_HINT}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="provider-age">보고 유효 시간</FieldLabel>
              <Select value={age} onValueChange={setAge}>
                <SelectTrigger id="provider-age" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {AGES.map((entry) => (
                      <SelectItem key={entry.value} value={entry.value}>
                        {entry.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <FieldDescription>이 시간 안에 새 보고가 없으면 기기 상태를 모르는 것으로 봐요. 추가한 뒤에는 바꿀 수 없어요.</FieldDescription>
            </Field>
          </FieldGroup>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={create.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="provider-form" disabled={create.isPending}>
            {create.isPending ? <Spinner data-icon="inline-start" /> : null}
            추가
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

const CHECKS = [
  { key: 'managed', ok: '관리됨', bad: '관리 안 됨' },
  { key: 'disk_encrypted', ok: '암호화됨', bad: '암호화 안 됨' },
  { key: 'firewall_enabled', ok: '방화벽 켜짐', bad: '방화벽 꺼짐' },
  { key: 'edr_healthy', ok: '백신 정상', bad: '백신 확인 필요' },
] as const

function ReportSection() {
  const query = useQuery({ queryKey: [...key, 'reports'], queryFn: () => apiFetch<{ reports: Report[] }>(reportsPath) })
  const [term, setTerm] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  const reports = query.data?.reports ?? []
  const wanted = term.trim().toLowerCase()
  const found = reports.filter((report) => `${report.device_serial} ${report.user_email}`.toLowerCase().includes(wanted))
  const shown = found.slice((page - 1) * pageSize, page * pageSize)

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading title="최근 기기 보고" description="기기마다 마지막으로 받은 상태예요. 최근 500대까지 보여요." />
      <ListState
        query={query}
        failed="기기 보고를 불러오지 못했어요."
        empty={reports.length === 0}
        emptyTitle="받은 보고가 없어요"
        emptyDescription="보고 도구를 연결하면 기기마다 상태가 여기에 보여요."
      >
        <InputGroup className="max-w-sm">
          <InputGroupAddon>
            <SearchIcon />
          </InputGroupAddon>
          <InputGroupInput
            aria-label="기기나 이메일 검색"
            placeholder="일련번호나 이메일로 검색"
            value={term}
            onChange={(event) => {
              setTerm(event.target.value)
              setPage(1)
            }}
          />
        </InputGroup>
        {found.length === 0 ? (
          <p className="py-8 text-center text-sm text-ink-2">찾는 기기가 없어요.</p>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>기기</TableHead>
                  <TableHead>상태</TableHead>
                  <TableHead>위험 점수</TableHead>
                  <TableHead>보고</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((report) => (
                  <TableRow key={report.device_serial}>
                    <TableCell>
                      <div className="flex flex-col">
                        <span className="font-medium text-ink">{report.user_email}</span>
                        <span className="text-xs text-ink-3">
                          <span className="font-mono">{report.device_serial}</span> · {OS_LABELS[report.os_family]} {report.os_version}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-normal">
                      <div className="flex min-w-44 flex-wrap gap-1">
                        {CHECKS.map((check) => (
                          <Badge key={check.key} variant={report[check.key] ? 'secondary' : 'warning'}>
                            {report[check.key] ? check.ok : check.bad}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="text-ink-2 tabular-nums">{report.risk_score}</TableCell>
                    <TableCell>
                      <div className="flex flex-col text-ink-2 tabular-nums">
                        <span>{formatDateTime(report.reported_at)}</span>
                        <span className="text-xs text-ink-3">
                          {report.provider_name}
                          {Date.parse(report.expires_at) <= query.dataUpdatedAt ? ' · 유효 시간 지남' : ''}
                        </span>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <Paginator
              page={page}
              pageSize={pageSize}
              total={found.length}
              onPage={setPage}
              onPageSize={(size) => {
                setPageSize(size)
                setPage(1)
              }}
            />
          </>
        )}
      </ListState>
    </section>
  )
}
