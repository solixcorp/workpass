import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { CopyIcon, PencilIcon, PlusIcon, PowerIcon, PowerOffIcon, SlidersHorizontalIcon, Trash2Icon } from 'lucide-react'
import { useMemo, useState, type ComponentProps, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ApiError, apiFetch } from '@/lib/api'
import { deleteMessage, type DeleteResult } from '@/lib/application-delete'
import { PROTOCOL_LABELS } from '@/lib/integrations'
import { useSelectAll } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { PickAllHead, usePrunePicks } from '@/components/pick'
import { ApplicationsBulkBar } from './applications-bulk-bar'
import { AppPolicyDialog } from './app-policy-dialog'
import { ApplicationEditDialog } from './application-edit-dialog'
import { TURN_OFF_FIRST } from './integration/delete-button'
import { filterApps, TURN_OFF_EFFECT } from './list-logic'
import { Day, OpenRow, RowMenu, SearchField } from './list-parts'
import { useUrlValue } from './people-data'

type AdminApplication = {
  slug: string
  name: string
  description: string
  protocol: 'bookmark' | 'saml' | 'wsfed' | 'oidc' | 'swa'
  binding: string | null
  launchUrl: string | null
  categoryGroup: string | null
  hideFromDashboard?: boolean
  iconKey?: string | null
  iconUrl?: string | null
  enabled: boolean
  protected?: boolean
  createdAt: string
}

const applicationsKey = ['admin', 'applications'] as const

const failureText = (cause: unknown, fallback: string) => (cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : fallback)

export function ApplicationsPage() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { can } = useAdminAccess()
  const manages = can('POST', '/api/admin/applications')
  const policies = can('PUT', '/api/admin/app-access-policies')
  const [pendingDelete, setPendingDelete] = useState<AdminApplication | null>(null)
  const [pendingOff, setPendingOff] = useState<AdminApplication | null>(null)
  const [policyApp, setPolicyApp] = useState<ComponentProps<typeof AppPolicyDialog>['app']>(null)
  const [editing, setEditing] = useState<AdminApplication | null>(null)
  // The search and the choices stay in the address, so coming back from an app finds the list as it was.
  const [term = '', setTerm] = useUrlValue('q')
  const [category = 'all', setCategory] = useUrlValue('category')
  const [kind = 'all', setKind] = useUrlValue('kind')
  const [state = 'all', setState] = useUrlValue('state')

  const { data, isPending, error } = useQuery({
    queryKey: applicationsKey,
    queryFn: async () =>
      (await apiFetch<{ applications: AdminApplication[] }>('/api/admin/applications')).applications,
  })

  const toggle = useMutation({
    mutationFn: ({ app, enabled }: { app: AdminApplication; enabled: boolean }) =>
      apiFetch(`/api/admin/applications/${app.slug}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: (_, { app, enabled }) => {
      toast.success(
        `${app.name} 앱을 ${enabled ? '켰어요' : '껐어요'}.`,
        // Turning on again is not undone from here: it would tell everyone once more that they have a new app.
        enabled ? { action: { label: '되돌리기', onClick: () => toggle.mutate({ app, enabled: false }) } } : undefined,
      )
    },
    onError: (cause: unknown) => toast.error(failureText(cause, '상태를 바꾸지 못했어요.')),
    onSettled: () => {
      setPendingOff(null)
      return queryClient.invalidateQueries({ queryKey: applicationsKey })
    },
  })

  const remove = useMutation({
    mutationFn: (slug: string) => apiFetch<DeleteResult>(`/api/admin/applications/${slug}`, { method: 'DELETE' }),
    onSuccess: (result) => {
      setPendingDelete(null)
      toast.success(deleteMessage(result))
      return queryClient.invalidateQueries({ queryKey: applicationsKey })
    },
    onError: (cause: unknown) => {
      setPendingDelete(null)
      toast.error(failureText(cause, '앱을 삭제하지 못했어요.'))
    },
  })

  const all = useMemo(() => data ?? [], [data])
  const categories = useMemo(() => [...new Set(all.flatMap((app) => app.categoryGroup ?? []))].sort((a, b) => a.localeCompare(b, 'ko')), [all])
  const kinds = useMemo(() => [...new Set(all.map((app) => app.protocol))].sort(), [all])
  const off = all.filter((app) => !app.enabled).length
  // A choice the list can no longer offer would filter everything away unseen.
  const chosen = {
    term,
    category: category === 'all' || category === 'none' || categories.includes(category) ? category : 'all',
    kind: kinds.includes(kind as AdminApplication['protocol']) ? kind : 'all',
    state: off && (state === 'on' || state === 'off') ? state : 'all',
  }
  const shown = useMemo(() => filterApps(all, chosen), [all, chosen.term, chosen.category, chosen.kind, chosen.state]) // eslint-disable-line react-hooks/exhaustive-deps -- chosen is new every render; its four values are what count
  const filtered = Boolean(term) || chosen.category !== 'all' || chosen.kind !== 'all' || chosen.state !== 'all'

  const ids = useMemo(() => (manages ? shown.map((app) => app.slug) : []), [shown, manages])
  useSelectAll(() => ids)
  usePrunePicks(data ? ids : undefined)

  const create = manages ? (
    <Button asChild>
      <Link to="/admin/applications/new">
        <PlusIcon data-icon="inline-start" />앱 연동 만들기
      </Link>
    </Button>
  ) : undefined

  const copy = (text: string, done: string) =>
    void navigator.clipboard.writeText(text).then(
      () => toast.success(done),
      () => toast.error('복사하지 못했어요.'),
    )

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-8">
      <PageHeader
        title="앱"
        description={manages ? '사용자 포털에 보이는 앱과 로그인 연동을 관리해요.' : '사용자 포털에 보이는 앱과 로그인 연동을 확인해요.'}
        actions={create}
      />

      <div className="flex flex-col gap-4">
        <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center">
          <SearchField label="이름, 식별자, 클라이언트 ID로 검색" value={term} onSearch={(text) => setTerm(text || undefined)} className="col-span-2 sm:w-80" />
          <Choice label="분류" value={chosen.category} onChange={setCategory}>
            <SelectItem value="all">모든 분류</SelectItem>
            {categories.map((entry) => (
              <SelectItem key={entry} value={entry}>
                {entry}
              </SelectItem>
            ))}
            {all.some((app) => !app.categoryGroup) ? <SelectItem value="none">분류 없음</SelectItem> : null}
          </Choice>
          <Choice label="로그인 방식" value={chosen.kind} onChange={setKind}>
            <SelectItem value="all">모든 방식</SelectItem>
            {kinds.map((entry) => (
              <SelectItem key={entry} value={entry}>
                {PROTOCOL_LABELS[entry]}
              </SelectItem>
            ))}
          </Choice>
          {/* Only while something is off is there anything to tell apart. */}
          {off ? (
            <Choice label="상태" value={chosen.state} onChange={setState}>
              <SelectItem value="all">켜짐·꺼짐 모두</SelectItem>
              <SelectItem value="on">켜진 앱</SelectItem>
              <SelectItem value="off">꺼진 앱 {off}개</SelectItem>
            </Choice>
          ) : null}
          {data ? (
            <span className="self-center text-[13px] text-ink-2 tabular-nums sm:ml-auto" aria-live="polite">
              {filtered ? `${all.length}개 중 ${shown.length}개` : `${all.length}개`}
            </span>
          ) : null}
        </div>

        {error ? (
          <Alert variant="destructive">
            <AlertDescription>앱 목록을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : isPending ? (
          <div className="flex flex-col gap-2">
            {Array.from({ length: 4 }, (_, index) => (
              <Skeleton key={index} className="h-12 rounded-md" />
            ))}
          </div>
        ) : shown.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{all.length === 0 ? '등록된 앱이 없어요' : '조건에 맞는 앱이 없어요'}</EmptyTitle>
              <EmptyDescription>
                {all.length === 0 ? (manages ? '앱 연동을 만들면 사용자 포털에 표시돼요.' : '관리자가 앱을 추가하면 여기에 나와요.') : '검색어나 고른 조건을 바꿔 보세요.'}
              </EmptyDescription>
            </EmptyHeader>
            {all.length === 0 && create ? <EmptyContent>{create}</EmptyContent> : null}
          </Empty>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                {manages ? <PickAllHead ids={ids} label="보이는 앱 모두 선택" /> : null}
                <TableHead>앱</TableHead>
                <TableHead className="max-md:hidden">분류</TableHead>
                <TableHead className="max-sm:hidden">방식</TableHead>
                <TableHead className="max-lg:hidden">등록일</TableHead>
                {manages ? (
                  <TableHead className="w-px">
                    <span className="sr-only">더 보기</span>
                  </TableHead>
                ) : null}
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((app) => (
                <OpenRow
                  key={app.slug}
                  pickable={manages}
                  id={app.slug}
                  label={app.name}
                  onOpen={() => void navigate({ to: '/admin/applications/$slug', params: { slug: app.slug } })}
                >
                  <TableCell className="w-full max-w-0">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex size-8 shrink-0 items-center justify-center overflow-hidden rounded-sm border bg-card">
                        {app.iconKey || app.iconUrl ? (
                          <img src={app.iconKey ? `/application/${app.slug}/icon` : (app.iconUrl ?? '')} alt="" className="size-full object-contain p-1" />
                        ) : (
                          <span className="text-[13px] font-medium text-ink-2">{app.name.slice(0, 1)}</span>
                        )}
                      </div>
                      <Link to="/admin/applications/$slug" params={{ slug: app.slug }} className="truncate font-medium text-ink underline-offset-4 hover:underline">
                        {app.name}
                      </Link>
                      {app.enabled ? null : <Badge variant="outline">꺼짐</Badge>}
                      {app.protected ? <Badge variant="secondary">기본 앱</Badge> : null}
                      {app.hideFromDashboard ? <Badge variant="outline">포털에서 숨김</Badge> : null}
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-ink-2 max-md:hidden">{app.categoryGroup ?? '—'}</TableCell>
                  {/* Most apps are bookmarks; only a sign-in connection is worth a word. */}
                  <TableCell className="whitespace-nowrap text-ink-2 max-sm:hidden">{app.protocol === 'bookmark' ? <span className="text-ink-3">{PROTOCOL_LABELS.bookmark}</span> : <Badge variant="outline">{PROTOCOL_LABELS[app.protocol]}</Badge>}</TableCell>
                  <TableCell className="text-ink-2 max-lg:hidden">
                    <Day value={app.createdAt} />
                  </TableCell>
                  {manages ? (
                    <TableCell className="w-px text-right">
                      <RowMenu label={app.name}>
                        <DropdownMenuItem onSelect={() => setEditing(app)}>
                          <PencilIcon />
                          정보 편집
                        </DropdownMenuItem>
                        {policies ? (
                          <DropdownMenuItem onSelect={() => setPolicyApp(app)}>
                            <SlidersHorizontalIcon />
                            로그인 조건
                          </DropdownMenuItem>
                        ) : null}
                        <DropdownMenuItem
                          onSelect={() =>
                            app.protocol === 'oidc' && app.binding ? copy(app.binding, '클라이언트 ID를 복사했어요.') : copy(app.slug, '식별자를 복사했어요.')
                          }
                        >
                          <CopyIcon />
                          {app.protocol === 'oidc' && app.binding ? '클라이언트 ID 복사' : '식별자 복사'}
                        </DropdownMenuItem>
                        {app.protected ? null : (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem disabled={toggle.isPending} onSelect={() => (app.enabled ? setPendingOff(app) : toggle.mutate({ app, enabled: true }))}>
                              {app.enabled ? <PowerOffIcon /> : <PowerIcon />}
                              {app.enabled ? '끄기' : '켜기'}
                            </DropdownMenuItem>
                            {/* While the app is on the server refuses; the reason is on the item itself. */}
                            <DropdownMenuItem variant="destructive" disabled={app.enabled} onSelect={() => setPendingDelete(app)}>
                              <Trash2Icon />
                              <span className="flex flex-col">
                                삭제
                                {app.enabled ? <span className="text-xs">{TURN_OFF_FIRST}</span> : null}
                              </span>
                            </DropdownMenuItem>
                          </>
                        )}
                      </RowMenu>
                    </TableCell>
                  ) : null}
                </OpenRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>

      <AppPolicyDialog app={policyApp} onClose={() => setPolicyApp(null)} />
      <ApplicationEditDialog app={editing} onClose={() => setEditing(null)} />

      <ConfirmDialog
        open={pendingOff !== null}
        title={`${pendingOff?.name ?? ''} 앱을 끌까요?`}
        description={TURN_OFF_EFFECT}
        confirmLabel="끄기"
        pending={toggle.isPending}
        onConfirm={() => pendingOff && toggle.mutate({ app: pendingOff, enabled: false })}
        onCancel={() => setPendingOff(null)}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        title={`${pendingDelete?.name ?? ''} 앱을 삭제할까요?`}
        description="포털에서 사라지고, 이 앱의 로그인 연동(클라이언트, 서비스 제공자 등)도 함께 지워져요. 되돌릴 수 없어요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete.slug)}
        onCancel={() => setPendingDelete(null)}
      />

      {manages ? <ApplicationsBulkBar applications={shown} /> : null}
    </div>
  )
}

function Choice({ label, value, onChange, children }: { label: string; value: string; onChange: (value: string | undefined) => void; children: ReactNode }) {
  return (
    <Select value={value} onValueChange={(next) => onChange(next === 'all' ? undefined : next)}>
      <SelectTrigger aria-label={label} className="w-full sm:w-40">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>{children}</SelectGroup>
      </SelectContent>
    </Select>
  )
}
