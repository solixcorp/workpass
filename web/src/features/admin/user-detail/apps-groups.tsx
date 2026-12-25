import { ConfirmAction, ConfirmDialog } from '@/components/confirm-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { PlusIcon, UserMinusIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { TargetList, usePrunePicks } from '@/components/pick'
import { BarButton, DELETE_KEY, runBulk, SelectionBar, SelectionDock } from '@/components/selection-bar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { canViewAdminNavPath } from '@/lib/admin-roles'
import { formatDay } from '@/lib/format'
import { sessionQuery } from '@/lib/queries'
import { clearPicks, usePicked, useSelectAll } from '@/lib/selection'
import { useAdminAccess } from '@/lib/use-admin-access'
import { directoryGroupsQuery, serverText } from '../people-data'
import { Day, SearchField } from '../list-parts'
import { ListPickHead, ListRow } from '../pickable'
import { UserAppsDialog } from '../user-apps-dialog'
import { Controls, Failed, Loading, More, MORE, Nothing, PICKABLE, Section, Under, useUserData } from './shared'

type UserApp = {
  slug: string
  name: string
  protocol: string
  enabled: boolean
  hidden: boolean
  icon: string | null
  access: 'everyone' | 'group' | 'none'
  via: string[]
  lastSignInAt: string | null
  entitlements?: string[]
}

const PROTOCOLS: Record<string, string> = { bookmark: '북마크', saml: 'SAML', wsfed: 'WS-Fed', oidc: 'OIDC', swa: 'SWA' }

/** Most apps are open to everyone; the list shows this many before "더 보기" and gets a search beyond it. */
const SHOWN = 10

/** What this person has and others may not comes first, then the apps they use, then the rest by name. */
const byInterest = (a: UserApp, b: UserApp) =>
  Number(a.access === 'everyone') - Number(b.access === 'everyone') ||
  (b.lastSignInAt ? Date.parse(b.lastSignInAt) : 0) - (a.lastSignInAt ? Date.parse(a.lastSignInAt) : 0) ||
  a.name.localeCompare(b.name, 'ko')

export function ApplicationsTab({ id, name, email }: { id: string; name: string; email: string }) {
  const { data: session } = useQuery(sessionQuery)
  const { superAdmin } = useAdminAccess()
  const canOpenApps = canViewAdminNavPath(session, '/admin/applications')
  const query = useUserData<{ applications: UserApp[] }>(id, 'applications')
  const [activity, setActivity] = useState(false)
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(SHOWN)
  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="앱 목록" />
  const mine = query.data.applications.filter((app) => app.access !== 'none').sort(byInterest)
  const found = mine.filter((app) => app.name.toLowerCase().includes(search.toLowerCase()))
  // A column of dashes says nothing: it is there once some app grants a permission.
  const entitled = mine.some((app) => app.entitlements?.length)
  return (
    <Section
      title="할당된 앱"
      count={mine.length}
      about={!mine.length ? undefined : superAdmin ? '앱을 주거나 빼려면 그룹이나 앱의 할당을 바꿔요.' : '이 사용자가 열 수 있는 앱이에요.'}
      action={
        <Button variant="outline" size="sm" onClick={() => setActivity(true)}>
          허용한 권한·위험 기록
        </Button>
      }
    >
      {mine.length > SHOWN ? (
        <SearchField
          label="앱 이름으로 찾기"
          value={search}
          onSearch={(text) => {
            setSearch(text)
            setLimit(SHOWN)
          }}
          className="my-1 sm:max-w-xs"
        />
      ) : null}
      {found.length === 0 ? (
        <Nothing>{mine.length ? '찾는 이름의 앱이 없어요.' : '이 사용자가 열 수 있는 앱이 없어요.'}</Nothing>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>앱</TableHead>
              <TableHead>할당 경로</TableHead>
              {entitled ? <TableHead className="max-md:hidden">권한</TableHead> : null}
              <TableHead className="max-md:hidden">방식</TableHead>
              <TableHead className="max-md:hidden">마지막 로그인</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {found.slice(0, limit).map((app) => (
              <TableRow key={app.slug}>
                <TableCell className="whitespace-normal">
                  <span className="flex items-center gap-2">
                    {canOpenApps ? (
                      <Link to="/admin/applications/$slug" params={{ slug: app.slug }} className="flex min-w-0 items-center gap-2.5 font-medium text-ink underline-offset-4 hover:underline">
                        <AppName app={app} />
                      </Link>
                    ) : (
                      <span className="flex min-w-0 items-center gap-2.5 font-medium text-ink">
                        <AppName app={app} />
                      </span>
                    )}
                    {app.enabled ? null : <Badge variant="outline">꺼짐</Badge>}
                  </span>
                  {app.lastSignInAt || app.entitlements?.length ? (
                    <Under className="pl-8.5" parts={[app.lastSignInAt && `마지막 로그인 ${formatDay(app.lastSignInAt)}`, ...(app.entitlements ?? [])]} />
                  ) : null}
                </TableCell>
                <TableCell className="whitespace-normal">
                  {app.access === 'everyone' ? (
                    <span className="text-ink-2">모두</span>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {app.via.map((name) => (
                        <Badge key={name} variant="secondary">{name}</Badge>
                      ))}
                    </div>
                  )}
                </TableCell>
                {entitled ? (
                  <TableCell className="whitespace-normal max-md:hidden">
                    <div className="flex flex-wrap gap-1">
                      {(app.entitlements ?? []).length ? app.entitlements!.map((entry) => <Badge key={entry} variant="outline" className="font-mono text-xs">{entry}</Badge>) : <span className="text-ink-3">—</span>}
                    </div>
                  </TableCell>
                ) : null}
                <TableCell className="text-ink-2 max-md:hidden">{PROTOCOLS[app.protocol] ?? app.protocol}</TableCell>
                <TableCell className="text-ink-2 max-md:hidden">{app.lastSignInAt ? <Day value={app.lastSignInAt} /> : <span className="text-ink-3">—</span>}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <More total={found.length} shown={limit} onMore={() => setLimit(limit + MORE)} />
      <UserAppsDialog user={activity ? { id, name, email } : null} onClose={() => setActivity(false)} />
    </Section>
  )
}

function AppName({ app }: { app: UserApp }) {
  return (
    <>
      {app.icon ? (
        <img src={app.icon} alt="" className="size-6 shrink-0 rounded-sm border object-contain" />
      ) : (
        <span className="flex size-6 shrink-0 items-center justify-center rounded-sm bg-surface-2 text-xs text-ink-2">{app.name.slice(0, 1)}</span>
      )}
      <span className="min-w-0 wrap-anywhere">{app.name}</span>
    </>
  )
}

export function GroupsTab({ id, canEdit }: { id: string; canEdit: boolean }) {
  const queryClient = useQueryClient()
  const query = useUserData<{ groups: Array<{ id: string; name: string; description: string | null }> }>(id, 'groups')
  const all = useQuery({ ...directoryGroupsQuery, enabled: canEdit })
  const [picked, setPicked] = useState('')

  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: ['admin', 'users', 'detail', id] })
    await queryClient.invalidateQueries({ queryKey: ['admin', 'groups'] })
  }
  const add = useMutation({
    mutationFn: (groupId: string) =>
      apiFetch(`/api/admin/directory-groups/${groupId}/members`, { method: 'POST', body: JSON.stringify({ userId: id }) }),
    onSuccess: async () => {
      setPicked('')
      toast.success('그룹에 추가했어요.')
      await refresh()
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '그룹에 추가하지 못했어요.')),
  })
  const remove = useMutation({
    mutationFn: (groupId: string) => apiFetch(`/api/admin/directory-groups/${groupId}/members/${id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('그룹에서 뺐어요.')
      await refresh()
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '그룹에서 빼지 못했어요.')),
  })

  // Picking: take the person out of several groups at once (and put them back from the toast).
  const picks = usePicked()
  const [bulkOpen, setBulkOpen] = useState(false)
  const loaded = query.data?.groups
  const ids = (loaded ?? []).map((group) => group.id)
  useSelectAll(() => (canEdit ? ids : []))
  usePrunePicks(loaded ? ids : undefined)
  useEffect(() => clearPicks, [])
  const chosen = (loaded ?? []).filter((group) => picks.has(group.id))

  const bulkRemove = useMutation({
    mutationFn: (targets: typeof chosen) =>
      runBulk(
        targets,
        (group) => apiFetch(`/api/admin/directory-groups/${group.id}/members/${id}`, { method: 'DELETE' }),
        {
          done: (n) => `그룹 ${n}개에서 뺐어요.`,
          partial: (done, failed) => `그룹 ${done}개에서는 뺐지만 ${failed}개에서는 빼지 못했어요.`,
          failed: '그룹에서 빼지 못했어요.',
        },
        (done) =>
          Promise.all(done.map((group) => apiFetch(`/api/admin/directory-groups/${group.id}/members`, { method: 'POST', body: JSON.stringify({ userId: id }) }))).finally(refresh),
      ),
    onSuccess: (run) => {
      if (!run.failed.length) clearPicks()
      setBulkOpen(false)
    },
    onSettled: refresh,
  })

  if (query.isPending) return <Loading />
  if (query.error) return <Failed what="그룹" />
  const joined = new Set(query.data.groups.map((group) => group.id))
  const choices = (all.data?.groups ?? []).filter((group) => !joined.has(group.id))

  const groups = query.data.groups
  const about = groups.length ? '그룹에 넣으면 그 그룹의 앱이 열려요.' : canEdit ? '아직 속한 그룹이 없어요. 그룹에 넣으면 그 그룹의 앱이 열려요.' : '어느 그룹에도 속하지 않았어요.'

  return (
    <section className="flex flex-col gap-4">
      <h2 className="sr-only">그룹</h2>
      <Controls about={canEdit && all.data && !choices.length ? '더 넣을 그룹이 없어요.' : about}>
        {canEdit && (!all.data || choices.length) ? (
          <div className="flex items-center gap-2">
            <Select value={picked} onValueChange={setPicked}>
              <SelectTrigger size="sm" aria-label="추가할 그룹" className="w-48" disabled={!all.data}>
                <SelectValue placeholder="그룹 고르기" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {choices.map((group) => (
                    <SelectItem key={group.id} value={group.id}>{group.name}</SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {/* Nothing to press until a group is chosen. */}
            <Button variant={picked ? 'default' : 'outline'} size="sm" disabled={!picked || add.isPending} onClick={() => add.mutate(picked)}>
              <PlusIcon data-icon="inline-start" />
              추가
            </Button>
          </div>
        ) : null}
      </Controls>
      {groups.length ? (
        <Table className={PICKABLE}>
          <TableHeader>
            <TableRow>
              <ListPickHead pickable={canEdit} ids={ids} label="그룹 모두 선택" />
              <TableHead>그룹</TableHead>
              <TableHead className="max-md:hidden">설명</TableHead>
              {canEdit ? <TableHead className="w-20" /> : null}
            </TableRow>
          </TableHeader>
          <TableBody>
            {groups.map((group) => (
              <ListRow key={group.id} pickable={canEdit} id={group.id} label={group.name}>
                <TableCell className="font-medium whitespace-normal">
                  {group.name}
                  {group.description ? <Under parts={[group.description]} /> : null}
                </TableCell>
                <TableCell className="whitespace-normal text-ink-2 max-md:hidden">{group.description || <span className="text-ink-3">—</span>}</TableCell>
                {canEdit ? (
                  <TableCell className="text-right">
                    <ConfirmAction
                      title={`${group.name} 그룹에서 뺄까요?`}
                      description="이 그룹으로 받던 앱 접근과 권한이 바로 사라져요. 앱에 이미 연결된 로그인 상태는 앱이 확인할 때까지 남을 수 있어요."
                      details={[{ label: '그룹', value: group.name }]}
                      confirmLabel="빼기"
                      onConfirm={() => remove.mutate(group.id)}
                    >
                      <Button variant="destructive-ghost" size="sm" aria-label={`${group.name}에서 빼기`} disabled={remove.isPending || bulkRemove.isPending}>
                        빼기
                      </Button>
                    </ConfirmAction>
                  </TableCell>
                ) : null}
              </ListRow>
            ))}
          </TableBody>
        </Table>
      ) : null}
      <ConfirmDialog
        open={bulkOpen}
        title={`그룹 ${chosen.length}개에서 뺄까요?`}
        description="이 그룹들로 받던 앱 접근과 권한이 바로 사라져요. 앱에 이미 연결된 로그인 상태는 앱이 확인할 때까지 남을 수 있어요."
        details={[{ label: '그룹', value: <TargetList items={chosen.map((group) => ({ key: group.id, label: group.name }))} /> }]}
        confirmLabel="빼기"
        pending={bulkRemove.isPending}
        onConfirm={() => bulkRemove.mutate(chosen)}
        onCancel={() => setBulkOpen(false)}
      />
      <SelectionDock count={chosen.length}>
        <SelectionBar count={chosen.length} label="고른 그룹" onClear={clearPicks}>
          <BarButton
            icon={UserMinusIcon}
            label="그룹에서 빼기"
            hotkey={DELETE_KEY}
            danger
            disabled={bulkRemove.isPending || remove.isPending}
            onClick={() => setBulkOpen(true)}
          />
        </SelectionBar>
      </SelectionDock>
    </section>
  )
}
