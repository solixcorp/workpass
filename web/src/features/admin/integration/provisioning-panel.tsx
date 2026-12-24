import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import {
  provisioningBody,
  provisioningDraft,
  ProvisioningError,
  secretNeeded,
  type ProvisioningDraft,
  type ProvisioningView as View,
} from '@/lib/provisioning'
import { useAdminAccess } from '@/lib/use-admin-access'
import { TURN_OFF_FIRST } from './delete-button'
import { Section, SettingRow } from './parts'

const AUTH_LABELS = { bearer: 'Bearer 토큰', oauth2: 'OAuth 2.0 클라이언트 자격 증명' } as const

const COUNT_LABELS: Array<[keyof View['counts'], string]> = [
  ['succeeded', '성공'],
  ['failed', '실패'],
  ['pending', '대기'],
  ['in_progress', '진행 중'],
  ['outcome_unknown', '결과 불명'],
]

const message = (error: unknown, fallback: string) => (error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : fallback)

/** Where this app's users are pushed to, as a SCIM 2.0 server, and a way to try it. */
export function ProvisioningPanel({ slug }: { slug: string }) {
  const queryClient = useQueryClient()
  const { can } = useAdminAccess()
  const key = ['admin', 'application', slug, 'provisioning']
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<View>(`/api/admin/applications/${slug}/provisioning`) })
  if (query.isPending) return <Skeleton className="h-64 w-full rounded-lg" />
  if (query.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>프로비저닝 설정을 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  const view = query.data
  if (!can('PUT', `/api/admin/applications/${slug}/provisioning`)) return <Summary view={view} />
  // A saved change starts the form over from what the server keeps.
  const saved = JSON.stringify([view.baseUrl, view.enabled, view.tokenSet, view.syncGroups, view.authMode, view.oauthTokenUrl, view.oauthClientId, view.oauthScope])
  return <Body key={saved} slug={slug} view={view} refresh={() => queryClient.invalidateQueries({ queryKey: key })} />
}

const INTRO = '이 앱을 열 수 있는 사람들을 앱의 SCIM 2.0 서버에 만들고 갱신하고, 더는 열 수 없게 되면 비활성화해요.'

function StatusBadges({ view }: { view: View }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Badge variant={view.configured ? (view.enabled ? 'success' : 'secondary') : 'outline'}>
        {view.configured ? (view.enabled ? '사용 중' : '꺼짐') : '연결 안 됨'}
      </Badge>
      {view.lastTestAt ? <Badge variant={view.lastTestOk ? 'success' : 'destructive'}>테스트 {view.lastTestOk ? '성공' : '실패'}</Badge> : null}
      {view.syncRunning ? <Badge variant="secondary">동기화 진행 중</Badge> : null}
    </div>
  )
}

function Counts({ view }: { view: View }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-3 tabular-nums">
      {COUNT_LABELS.map(([countKey, label]) => (
        <span key={countKey}>
          {label} {view.counts[countKey]}
        </span>
      ))}
      {view.syncGroups || view.groupCount > 0 ? <span>동기화된 그룹 {view.groupCount}개</span> : null}
    </div>
  )
}

/** The same connection for an administrator who only looks. */
function Summary({ view }: { view: View }) {
  return (
    <Section title="프로비저닝">
      <SettingRow title="상태" description={INTRO}>
        <StatusBadges view={view} />
      </SettingRow>
      {view.configured ? (
        <>
          <SettingRow title="SCIM 서버 주소">
            <span className="break-all font-mono text-[13px] text-ink">{view.baseUrl}</span>
          </SettingRow>
          <SettingRow title="인증 방식">
            <span className="text-sm text-ink">{AUTH_LABELS[view.authMode]}</span>
          </SettingRow>
          <SettingRow title="그룹 동기화">
            <span className="text-sm text-ink">{view.syncGroups ? '사용' : '사용 안 함'}</span>
          </SettingRow>
          <SettingRow title="동기화 결과">
            <Counts view={view} />
            <span className="text-xs text-ink-3">{view.lastSyncAt ? `마지막 동기화 ${formatDateTime(view.lastSyncAt)}` : '아직 동기화한 적이 없어요.'}</span>
          </SettingRow>
        </>
      ) : null}
    </Section>
  )
}

function Body({ slug, view, refresh }: { slug: string; view: View; refresh: () => Promise<unknown> }) {
  const [draft, setDraft] = useState(() => provisioningDraft(view))
  const patch = (next: Partial<ProvisioningDraft>) => setDraft((current) => ({ ...current, ...next }))
  const [failure, setFailure] = useState<string | null>(null)
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null)
  const [removing, setRemoving] = useState(false)
  const bearer = draft.authMode === 'bearer'
  const needed = secretNeeded(view, draft)
  const secretHint = needed === 'moved' ? '주소의 서버가 바뀌어서 다시 입력해야 해요. 저장된 값은 새 서버로 보내지 않아요.' : needed ? null : '비워 두면 저장된 값을 그대로 써요.'
  const save = useMutation({
    mutationFn: async () => apiFetch(`/api/admin/applications/${slug}/provisioning`, { method: 'PUT', body: JSON.stringify(provisioningBody(view, draft)) }),
    onSuccess: async () => {
      setFailure(null)
      patch({ bearerToken: '', clientSecret: '' })
      toast.success('저장했어요.')
      await refresh()
    },
    onError: (error) => setFailure(error instanceof ProvisioningError ? error.message : message(error, '저장하지 못했어요.')),
  })
  const test = useMutation({
    mutationFn: () => apiFetch<{ ok: boolean; httpStatus?: number; error?: string }>(`/api/admin/applications/${slug}/provisioning/test`, { method: 'POST', body: '{}' }),
    onSuccess: async (outcome) => {
      setResult(outcome.ok ? { ok: true, text: `연결했어요. (HTTP ${outcome.httpStatus ?? 200})` } : { ok: false, text: outcome.error ?? '연결하지 못했어요.' })
      await refresh()
    },
    onError: (error) => setResult({ ok: false, text: message(error, '연결하지 못했어요.') }),
  })
  const sync = useMutation({
    mutationFn: () => apiFetch<{ processed: number; succeeded: number; failed: number; remaining: number; groupsSynced: number; groupsFailed: number }>(`/api/admin/applications/${slug}/provisioning/sync`, { method: 'POST', body: '{}' }),
    onSuccess: async (outcome) => {
      setResult({
        ok: outcome.failed === 0 && (outcome.groupsFailed ?? 0) === 0,
        text: `${view.syncGroups || (outcome.groupsSynced ?? 0) > 0 || (outcome.groupsFailed ?? 0) > 0 ? `사용자 ${outcome.processed}명 처리: 성공 ${outcome.succeeded}, 실패 ${outcome.failed} · 그룹 성공 ${outcome.groupsSynced ?? 0}, 실패 ${outcome.groupsFailed ?? 0}` : `${outcome.processed}명 처리: 성공 ${outcome.succeeded}, 실패 ${outcome.failed}`}.${outcome.remaining ? ` 아직 ${outcome.remaining}명이 남았어요. 다시 누르세요.` : ''}`,
      })
      await refresh()
    },
    onError: (error) => setResult({ ok: false, text: message(error, '동기화하지 못했어요.') }),
  })
  const remove = useMutation({
    mutationFn: () => apiFetch(`/api/admin/applications/${slug}/provisioning`, { method: 'DELETE' }),
    onSuccess: async () => {
      setRemoving(false)
      toast.success('연결을 지웠어요.')
      await refresh()
    },
    onError: (error) => {
      setRemoving(false)
      toast.error(message(error, '지우지 못했어요.'))
    },
  })

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-xl text-[13px] text-ink-2">{INTRO}</p>
        <StatusBadges view={view} />
      </div>

      {!view.canStoreSecrets ? (
        <Alert variant="destructive">
          <AlertDescription>서버에 비밀값을 암호화할 키(AEAD_SEALING_KEY)가 없어서 토큰을 저장할 수 없어요. 배포 설정에 키를 넣은 뒤 이용하세요.</AlertDescription>
        </Alert>
      ) : null}

      <section className="flex flex-col gap-4 rounded-lg border bg-card p-5">
        <Field>
          <FieldLabel htmlFor="prov-url">SCIM 서버 주소</FieldLabel>
          <Input
            id="prov-url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://app.example.com/scim/v2"
            value={draft.baseUrl}
            onChange={(event) => patch({ baseUrl: event.target.value })}
          />
          <FieldDescription>https 주소만 쓸 수 있어요. 내부망 주소는 받지 않아요.</FieldDescription>
        </Field>
        <Field>
          <FieldLabel htmlFor="prov-auth">인증 방식</FieldLabel>
          <Select value={draft.authMode} onValueChange={(value) => patch({ authMode: value as ProvisioningDraft['authMode'] })}>
            <SelectTrigger id="prov-auth" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="bearer">{AUTH_LABELS.bearer}</SelectItem>
                <SelectItem value="oauth2">{AUTH_LABELS.oauth2}</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
          <FieldDescription>
            {bearer ? '앱이 준 고정 토큰으로 연결해요.' : '토큰 발급 주소에서 짧게 쓰는 토큰을 그때그때 받아 연결해요.'}
          </FieldDescription>
        </Field>
        {bearer ? (
          <Field>
            <FieldLabel htmlFor="prov-token">Bearer 토큰</FieldLabel>
            <Input
              id="prov-token"
              type="password"
              autoComplete="new-password"
              placeholder={needed ? 'SCIM 서버가 준 토큰' : '저장되어 있어요'}
              value={draft.bearerToken}
              onChange={(event) => patch({ bearerToken: event.target.value })}
            />
            {secretHint ? <FieldDescription>{secretHint}</FieldDescription> : null}
          </Field>
        ) : (
          <>
            <Field>
              <FieldLabel htmlFor="prov-oauth-url">토큰 발급 주소 (Token URL)</FieldLabel>
              <Input
                id="prov-oauth-url"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://auth.example.com/oauth/token"
                value={draft.oauthTokenUrl}
                onChange={(event) => patch({ oauthTokenUrl: event.target.value })}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="prov-oauth-id">클라이언트 ID</FieldLabel>
              <Input
                id="prov-oauth-id"
                autoComplete="off"
                spellCheck={false}
                value={draft.oauthClientId}
                onChange={(event) => patch({ oauthClientId: event.target.value })}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="prov-oauth-secret">클라이언트 비밀키</FieldLabel>
              <Input
                id="prov-oauth-secret"
                type="password"
                autoComplete="new-password"
                placeholder={needed ? undefined : '저장되어 있어요'}
                value={draft.clientSecret}
                onChange={(event) => patch({ clientSecret: event.target.value })}
              />
              {secretHint ? <FieldDescription>{secretHint}</FieldDescription> : null}
            </Field>
            <Field>
              <FieldLabel htmlFor="prov-oauth-scope">범위 (Scope)</FieldLabel>
              <Input
                id="prov-oauth-scope"
                autoComplete="off"
                spellCheck={false}
                value={draft.oauthScope}
                onChange={(event) => patch({ oauthScope: event.target.value })}
              />
              <FieldDescription>앱이 요구할 때만 넣으세요. 선택 사항이에요.</FieldDescription>
            </Field>
          </>
        )}
        <Field orientation="horizontal">
          <Switch id="prov-enabled" checked={draft.enabled} onCheckedChange={(enabled) => patch({ enabled })} />
          <FieldLabel htmlFor="prov-enabled">사용</FieldLabel>
        </Field>
        <Field orientation="horizontal">
          <Switch id="prov-sync-groups" checked={draft.syncGroups} onCheckedChange={(syncGroups) => patch({ syncGroups })} />
          <FieldContent>
            <FieldLabel htmlFor="prov-sync-groups">그룹 동기화 (/Groups)</FieldLabel>
            <FieldDescription>이 앱에 연결된 디렉터리 그룹과 구성원도 함께 전달해요.</FieldDescription>
          </FieldContent>
        </Field>
        {failure ? (
          <Alert variant="destructive">
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            disabled={save.isPending}
            onClick={() => {
              setFailure(null)
              save.mutate()
            }}
          >
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
          {view.configured ? (
            <Button variant="destructive-ghost" disabled={view.enabled} aria-describedby={view.enabled ? 'prov-remove-note' : undefined} onClick={() => setRemoving(true)}>
              연결 지우기
            </Button>
          ) : null}
          {view.configured && view.enabled ? (
            <span id="prov-remove-note" className="text-xs text-ink-3">
              연결은 {TURN_OFF_FIRST}
            </span>
          ) : null}
        </div>
      </section>

      {view.configured ? (
        <section className="flex flex-col gap-4 rounded-lg border bg-card p-5">
          <h3 className="text-sm font-semibold text-ink">연결 확인과 동기화</h3>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" disabled={test.isPending} onClick={() => { setResult(null); test.mutate() }}>
              {test.isPending ? <Spinner data-icon="inline-start" /> : null}
              연결 테스트
            </Button>
            <Button variant="outline" disabled={sync.isPending || !view.enabled || view.syncRunning} title={view.enabled ? undefined : '먼저 사용을 켜고 저장하세요'} onClick={() => { setResult(null); sync.mutate() }}>
              {sync.isPending ? <Spinner data-icon="inline-start" /> : null}
              지금 동기화
            </Button>
          </div>
          {result ? (
            <Alert variant={result.ok ? 'success' : 'destructive'}>
              <AlertDescription className="break-all">{result.text}</AlertDescription>
            </Alert>
          ) : null}
          <Counts view={view} />
          <p className="text-xs text-ink-3">
            {view.lastTestAt ? `마지막 테스트 ${formatDateTime(view.lastTestAt)}. ` : ''}
            {view.lastSyncAt ? `마지막 동기화 ${formatDateTime(view.lastSyncAt)}. ` : '아직 동기화한 적이 없어요. '}
            자세한 기록은 <Link to="/admin/integrations" search={{ tab: 'provisioning' }} className="text-ink-2 underline underline-offset-4">계정 전달 화면</Link>에서 볼 수 있어요.
          </p>
        </section>
      ) : null}

      <ConfirmDialog
        open={removing}
        title="이 앱의 프로비저닝 연결을 지울까요?"
        description="주소와 비밀값이 삭제되고 더는 사용자가 앱으로 전달되지 않아요. 이미 앱에 만들어진 계정은 그대로 남아요."
        confirmLabel="지우기"
        pending={remove.isPending}
        onConfirm={() => remove.mutate()}
        onCancel={() => setRemoving(false)}
      />
    </div>
  )
}
