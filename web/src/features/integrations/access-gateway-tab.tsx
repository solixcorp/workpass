import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { CopyButton } from '@/components/copy-button'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AssignmentChooser } from '@/features/admin/integration/parts'
import { ApiError, apiFetch } from '@/lib/api'
import type { DirectoryGroup } from '@/lib/integrations'
import {
  GATEWAY_HEADERS,
  gatewaySecretReason,
  newSigningKey,
  prepareGateway,
  serverText,
  SLUG_HINT,
  suggestSlug,
  type GatewayApp,
  type GatewayDraft,
} from './forms'
import { ConnectDialog, DeleteButton, FormFailure, ListState, SectionHeading, TURN_OFF_FIRST } from './hub-parts'

const path = '/api/admin/access-gateway-apps'
const queryKey = ['admin', 'integrations', 'access-gateway'] as const
const appPath = (slug: string) => `${path}/${encodeURIComponent(slug)}`
const proxyAddress = (slug: string) => `${window.location.origin}/api/gateway/proxy/${slug}/`

/** Every group, so an app's groups can be shown by name however many there are. */
async function fetchGroups(): Promise<DirectoryGroup[]> {
  const groups: DirectoryGroup[] = []
  let cursor: string | null = null
  do {
    const page: { groups: DirectoryGroup[]; nextCursor: string | null } = await apiFetch(
      `/api/admin/directory-groups?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
    )
    groups.push(...page.groups)
    cursor = page.nextCursor
  } while (cursor && groups.length < 2000)
  return groups.sort((a, b) => a.name.localeCompare(b.name, 'ko'))
}

/** Web apps that WorkPass stands in front of. */
export function AccessGatewayTab() {
  const client = useQueryClient()
  const query = useQuery({ queryKey, queryFn: () => apiFetch<{ apps: GatewayApp[] }>(path) })
  const groups = useQuery({ queryKey: ['admin', 'groups', 'names'], queryFn: fetchGroups })
  const [editing, setEditing] = useState<GatewayApp | 'new' | null>(null)
  const [connecting, setConnecting] = useState<Pick<GatewayApp, 'slug' | 'name'> | null>(null)
  const [deleting, setDeleting] = useState<GatewayApp | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey: ['admin', 'integrations'] })
  const apps = query.data?.apps ?? []

  const toggle = useMutation({
    mutationFn: (app: GatewayApp) => apiFetch(`${appPath(app.slug)}/${app.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: (_result, app) => toast.success(app.enabled ? `${app.name}을(를) 껐어요. 이 주소로는 열 수 없어요.` : `${app.name}을(를) 켰어요.`),
    onError: (error) => toast.error(serverText(error, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (app: GatewayApp) => apiFetch(appPath(app.slug), { method: 'DELETE' }),
    onSuccess: () => {
      setDeleting(null)
      toast.success('앱을 삭제했어요.')
    },
    onError: (error) => {
      setDeleting(null)
      toast.error(error instanceof ApiError && error.status === 409 ? TURN_OFF_FIRST : '삭제하지 못했어요.')
    },
    onSettled: refresh,
  })
  const busy = toggle.isPending || remove.isPending

  const groupNames = (app: GatewayApp) => {
    if (app.allowed_group_ids.length === 0) return '모든 사용자'
    if (!groups.data) return `그룹 ${app.allowed_group_ids.length}개`
    return app.allowed_group_ids.map((id) => groups.data.find((group) => group.id === id)?.name ?? '삭제된 그룹').join(', ')
  }

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        title="기존 웹 앱 보호 (리버스 프록시)"
        description="로그인 기능이 없는 웹 앱을 WorkPass 뒤에 두고, 로그인한 사용자만 열게 해요. 누가 들어왔는지는 요청 헤더로 앱에 알려 줘요."
        action={
          <Button variant="outline" size="sm" onClick={() => setEditing('new')}>
            <PlusIcon data-icon="inline-start" />앱 추가
          </Button>
        }
      />
      <ListState
        query={query}
        failed="앱 목록을 불러오지 못했어요."
        empty={apps.length === 0}
        emptyTitle="보호하는 앱이 없어요"
        emptyDescription="사내 위키나 관리 도구처럼 직접 고칠 수 없는 웹 앱을 추가할 수 있어요."
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>앱</TableHead>
              <TableHead>열 수 있는 사람</TableHead>
              <TableHead className="bg-background sm:sticky sm:right-0">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {apps.map((app) => (
              <TableRow key={app.id}>
                <TableCell className="max-w-72 whitespace-normal">
                  <div className="flex min-w-40 flex-col gap-0.5">
                    <span className="font-medium text-ink">{app.name}</span>
                    <span className="text-xs break-all text-ink-3">{app.upstream_origin}</span>
                  </div>
                </TableCell>
                <TableCell className="max-w-64 whitespace-normal">
                  <div className="flex min-w-32 flex-wrap items-center gap-1.5 text-ink-2">
                    {groupNames(app)}
                    {app.require_mfa ? <Badge variant="secondary">2차 인증 필수</Badge> : null}
                  </div>
                </TableCell>
                <TableCell className="bg-background sm:sticky sm:right-0">
                  <div className="flex items-center gap-1.5">
                    <Switch aria-label={`${app.name} 사용`} checked={app.enabled} disabled={busy} onCheckedChange={() => toggle.mutate(app)} />
                    <Button variant="outline" size="sm" className="ml-1" onClick={() => setConnecting(app)}>
                      연결 주소
                    </Button>
                    <Button variant="outline" size="sm" onClick={() => setEditing(app)}>
                      편집
                    </Button>
                    <DeleteButton label={`${app.name} 삭제`} blocked={app.enabled ? TURN_OFF_FIRST : null} disabled={busy} onClick={() => setDeleting(app)} />
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      {editing ? (
        <GatewayDialog
          stored={editing === 'new' ? null : editing}
          taken={apps.map((app) => app.slug)}
          groups={groups.data}
          groupsPending={groups.isPending}
          groupsFailed={groups.isError}
          onClose={() => setEditing(null)}
          onSaved={async (created) => {
            await refresh()
            setEditing(null)
            if (created) setConnecting(created)
          }}
        />
      ) : null}
      {connecting ? (
        <ConnectDialog
          title={`${connecting.name} 연결 주소`}
          description="둘 중 하나만 쓰면 돼요. 앱을 켜야 주소가 열려요."
          fields={[
            { label: '사용자가 여는 주소', value: proxyAddress(connecting.slug), hint: 'WorkPass가 요청을 앱으로 넘겨 줘요. 앱 서버는 이 경로로 들어온 요청만 받게 하세요.' },
            {
              label: 'ForwardAuth 주소',
              value: `${window.location.origin}/api/gateway/forward-auth/${connecting.slug}`,
              hint: 'Traefik이나 nginx를 이미 쓰고 있다면 인증 확인 주소로 등록하세요.',
            },
          ]}
          onClose={() => setConnecting(null)}
        >
          <p className="text-[13px] text-ink-2">
            앱은 요청마다 <span className="font-mono text-xs">X-WorkPass-Gateway-Token</span> 헤더의 서명(HS256)을 서명 키로 확인해야 해요. 확인하지 않으면 다른 경로로 들어온 요청을 가려낼 수 없어요.
          </p>
        </ConnectDialog>
      ) : null}
      <ConfirmDialog
        open={deleting !== null}
        title={`${deleting?.name ?? ''}을(를) 삭제할까요?`}
        description="연결 주소와 서명 키가 지워져요. 앱 서버 자체는 그대로 남아요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onCancel={() => setDeleting(null)}
        onConfirm={() => deleting && remove.mutate(deleting)}
      />
    </section>
  )
}

function GatewayDialog({
  stored,
  taken,
  groups,
  groupsPending,
  groupsFailed,
  onClose,
  onSaved,
}: {
  stored: GatewayApp | null
  taken: string[]
  groups: DirectoryGroup[] | undefined
  groupsPending: boolean
  groupsFailed: boolean
  onClose: () => void
  onSaved: (created: GatewayApp | null) => Promise<unknown>
}) {
  const [draft, setDraft] = useState<GatewayDraft>({
    name: stored?.name ?? '',
    slug: stored?.slug ?? '',
    upstream: stored?.upstream_origin ?? '',
    access: stored?.allowed_group_ids.length ? 'groups' : 'everyone',
    groups: stored?.allowed_group_ids ?? [],
    requireMfa: stored?.require_mfa ?? false,
    secret: '',
    headers: Object.fromEntries(GATEWAY_HEADERS.map((header) => [header.key, stored?.[header.key] ?? header.initial])) as GatewayDraft['headers'],
  })
  const [slugTyped, setSlugTyped] = useState(false)
  const [generated, setGenerated] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const change = (next: Partial<GatewayDraft>) => setDraft((current) => ({ ...current, ...next }))
  const secretReason = stored ? gatewaySecretReason(draft.upstream, stored) : null
  const missingGroups = groups ? draft.groups.filter((id) => !groups.some((group) => group.id === id)) : []

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiFetch<{ app: GatewayApp }>(stored ? appPath(stored.slug) : path, { method: stored ? 'PUT' : 'POST', body: JSON.stringify(body) }),
    onSuccess: async (result) => {
      toast.success(stored ? '앱을 저장했어요.' : '앱을 추가했어요. 연결을 마친 뒤 켜세요.')
      await onSaved(stored ? null : result.app)
    },
    onError: (error) =>
      setFailure(
        error instanceof ApiError && /^(Upstream origin|Invalid upstream origin)/.test(error.message)
          ? '앱 주소는 인터넷에서 닿는 공개 https 주소여야 해요. 사내 주소나 IP는 쓸 수 없어요.'
          : serverText(error, '저장하지 못했어요. 입력한 값을 확인하세요.'),
      ),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareGateway(draft, stored, taken)
    setFailure(prepared.error)
    if (prepared.error === null) save.mutate(prepared.body)
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{stored ? '보호하는 앱 편집' : '보호할 앱 추가'}</DialogTitle>
          <DialogDescription>{stored ? '앱 주소와 열 수 있는 사람을 바꿔요.' : '꺼진 상태로 추가돼요. 다음 화면에서 연결 주소를 알려 줘요.'}</DialogDescription>
        </DialogHeader>
        <form id="gateway-form" noValidate onSubmit={submit}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="gw-name">이름</FieldLabel>
              <Input
                id="gw-name"
                autoComplete="off"
                maxLength={200}
                value={draft.name}
                onChange={(event) => change({ name: event.target.value, ...(stored || slugTyped ? {} : { slug: suggestSlug(event.target.value) }) })}
              />
            </Field>
            {stored ? null : (
              <Field>
                <FieldLabel htmlFor="gw-slug">식별자</FieldLabel>
                <Input
                  id="gw-slug"
                  autoComplete="off"
                  spellCheck={false}
                  maxLength={63}
                  placeholder="wiki"
                  value={draft.slug}
                  onChange={(event) => {
                    setSlugTyped(true)
                    change({ slug: event.target.value })
                  }}
                />
                <FieldDescription>연결 주소에 들어가요. {SLUG_HINT}</FieldDescription>
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor="gw-origin">앱 주소</FieldLabel>
              <Input
                id="gw-origin"
                type="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://wiki.example.com"
                value={draft.upstream}
                onChange={(event) => change({ upstream: event.target.value })}
              />
              <FieldDescription>인터넷에서 닿는 https 주소를 경로 없이 적으세요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="gw-secret">서명 키</FieldLabel>
              <div className="flex items-center gap-2">
                <Input
                  id="gw-secret"
                  type={generated ? 'text' : 'password'}
                  className={generated ? 'font-mono text-[13px]' : undefined}
                  autoComplete="new-password"
                  spellCheck={false}
                  value={draft.secret}
                  onChange={(event) => {
                    setGenerated(false)
                    change({ secret: event.target.value })
                  }}
                />
                {generated ? <CopyButton size="sm" text={draft.secret} label="서명 키 복사" /> : null}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setGenerated(true)
                    change({ secret: newSigningKey() })
                  }}
                >
                  새로 만들기
                </Button>
              </div>
              <FieldDescription>
                {secretReason ??
                  (generated
                    ? '지금 복사해 앱 서버에도 넣으세요. 저장한 뒤에는 다시 볼 수 없어요.'
                    : stored
                      ? '비워 두면 지금 키를 그대로 써요. 바꾸면 앱 서버의 키도 함께 바꿔야 해요.'
                      : '앱이 WorkPass가 보낸 요청인지 확인할 때 써요. 32자 이상이고, 앱 서버에도 같은 키를 넣어요.')}
              </FieldDescription>
            </Field>
            <FieldSet>
              <FieldLegend variant="label">열 수 있는 사람</FieldLegend>
              <AssignmentChooser
                choice={draft.access}
                onChoice={(access) => access !== 'later' && change({ access })}
                groups={groups}
                loading={groupsPending}
                failed={groupsFailed}
                selected={draft.groups}
                onSelected={(selected) => change({ groups: selected })}
                allowLater={false}
              />
              {draft.access === 'groups' && missingGroups.length ? (
                <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-ink-2">
                  삭제된 그룹 {missingGroups.length}개가 남아 있어요.
                  <Button type="button" variant="outline" size="xs" onClick={() => change({ groups: draft.groups.filter((id) => !missingGroups.includes(id)) })}>
                    빼기
                  </Button>
                </div>
              ) : null}
            </FieldSet>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="gw-mfa">2차 인증 필수</FieldLabel>
                <FieldDescription>2차 인증까지 마친 세션만 앱을 열 수 있어요.</FieldDescription>
              </FieldContent>
              <Switch id="gw-mfa" checked={draft.requireMfa} onCheckedChange={(requireMfa) => change({ requireMfa })} />
            </Field>
            <FieldSet>
              <FieldLegend variant="label">앱에 알려 줄 헤더 이름</FieldLegend>
              <FieldDescription>앱이 다른 이름을 기다릴 때만 바꾸세요.</FieldDescription>
              <div className="grid gap-3 sm:grid-cols-2">
                {GATEWAY_HEADERS.map((header) => (
                  <Field key={header.key}>
                    <FieldLabel htmlFor={`gw-${header.key}`}>{header.label}</FieldLabel>
                    <Input
                      id={`gw-${header.key}`}
                      autoComplete="off"
                      spellCheck={false}
                      maxLength={64}
                      value={draft.headers[header.key]}
                      onChange={(event) => change({ headers: { ...draft.headers, [header.key]: event.target.value } })}
                    />
                  </Field>
                ))}
              </div>
            </FieldSet>
          </FieldGroup>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="gateway-form" disabled={save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            {stored ? '저장' : '추가'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
