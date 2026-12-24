import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { SlidersHorizontalIcon, XIcon } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Paginator } from '@/components/paginator'
import { AUDIT_RANGES, auditFiltersFrom, auditParams, auditSearch, hidesReads, looksLikeQuery, NO_AUDIT_FILTERS, type AuditFilters } from '@/features/admin/list-logic'
import { usePeople } from '@/features/admin/people-data'
import { ApiError, apiFetch } from '@/lib/api'
import { EVENT_FAMILIES, eventLabel } from '@/lib/audit-labels'
import { formatDay, formatExact, formatTime } from '@/lib/format'
import { traceCodeIn } from '@/lib/trace-search'
import { useAdminAccess } from '@/lib/use-admin-access'
import { AuditDetail } from './audit-detail'
import { PersonPicker, type PickedPerson } from './person-picker'
import { QueryBar } from './query-bar'
import { generatedId, peopleOf, RESOURCE_KIND_LABELS, resourceText, type AuditEvent, type AuditPage, type AuditResource } from './types'

const FAMILIES = EVENT_FAMILIES.map((entry) => entry.value)
function Pick({ label, value, onChange, children }: { label: string; value: string; onChange: (value: string) => void; children: React.ReactNode }) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label} className="w-full sm:w-36">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>{children}</SelectGroup>
      </SelectContent>
    </Select>
  )
}

/**
 * The filters, kept in the address for the log page (so a link can open a filtered log and "back" keeps it)
 * and in memory inside another page.
 */
function useFilters(inAddress: boolean): [AuditFilters, (next: AuditFilters) => void] {
  const search = useSearch({ strict: false }) as Record<string, unknown>
  const navigate = useNavigate()
  const [local, setLocal] = useState<AuditFilters>(NO_AUDIT_FILTERS)
  if (!inAddress) return [local, setLocal]
  return [
    auditFiltersFrom(search, FAMILIES),
    (next) => void navigate({ to: '.', search: ((previous: Record<string, unknown>) => ({ ...previous, ...auditSearch(next) })) as never, replace: true, resetScroll: false }),
  ]
}

/**
 * A name for who did it or to whom. A target is not always an account: an app or a setting goes by its own
 * key, which reads; a generated id does not, so it stays in the tooltip and in the event's detail.
 */
function Who({ id, person }: { id: string | null; person: AuditEvent['actor'] }) {
  if (person) return <>{person.name}</>
  return (
    <span className="text-ink-3" title={id ?? undefined}>
      {id && !generatedId(id) ? id : '—'}
    </span>
  )
}

/** A group, app, organization, place or policy by name, its kind beside it. */
function Thing({ resource }: { resource: AuditResource }) {
  return (
    <span title={resource.id ?? undefined}>
      {resource.name ? <span className="text-ink-3">{RESOURCE_KIND_LABELS[resource.kind]} </span> : null}
      <span className={resource.name ? undefined : 'text-ink-3'}>{resourceText(resource)}</span>
    </span>
  )
}

/**
 * Who or what an event was about. A person comes first; a group or organization they were put in or taken out
 * of is said under their name.
 */
function About({ event }: { event: AuditEvent }) {
  if (event.target) {
    return (
      <>
        {event.target_user_id === event.actor_user_id ? <span className="text-ink-3">본인</span> : event.target.name}
        {event.resource ? (
          <span className="block text-xs">
            <Thing resource={event.resource} />
          </span>
        ) : null}
      </>
    )
  }
  if (event.resource) return <Thing resource={event.resource} />
  if (event.target_user_id !== null && event.target_user_id === event.actor_user_id) return <span className="text-ink-3">본인</span>
  return <Who id={event.target_user_id} person={null} />
}

/** Whether there is anything to say after the actor on a phone's one line. */
const hasObject = (event: AuditEvent) =>
  Boolean(event.resource) || Boolean(event.target_user_id && event.target_user_id !== event.actor_user_id && (event.target || !generatedId(event.target_user_id)))

/**
 * The audit log: one row of filters, the events by day, and a panel that opens one event in full.
 * With `userId` it shows what one person did and what was done to them.
 */
export function AuditView({ userId, keyPrefix, inAddress = false }: { userId?: string; keyPrefix: string; inAddress?: boolean }) {
  const [filters, setFilters] = useFilters(inAddress)
  const [pageSize, setPageSize] = useState(25)
  // A page number belongs to the filters it was chosen under.
  const filterKey = JSON.stringify(filters)
  const [chosenPage, setChosenPage] = useState({ key: filterKey, page: 1 })
  const page = chosenPage.key === filterKey ? chosenPage.page : 1
  const setPage = (next: number) => setChosenPage({ key: filterKey, page: next })
  const [advanced, setAdvanced] = useState(false)
  const [picked, setPicked] = useState<PickedPerson | null>(null)
  const [open, setOpen] = useState<AuditEvent | null>(null)
  const { superAdmin, can } = useAdminAccess()
  const queryClient = useQueryClient()

  // A person named by the address alone is looked up for their name.
  const unknown = filters.user && picked?.id !== filters.user && can('GET', '/api/admin/users/id/detail') ? filters.user : null
  const { people } = usePeople(unknown ? [unknown] : [])
  const found = unknown ? people.get(unknown) : undefined
  const person: PickedPerson | null = !filters.user
    ? null
    : picked?.id === filters.user
      ? picked
      : { id: filters.user, name: found?.name ?? `ID ${filters.user.slice(0, 8)}`, email: found?.email ?? '' }

  const query = useQuery({
    queryKey: [keyPrefix, 'audit', userId ?? null, filters, page, pageSize],
    queryFn: () => {
      const params = auditParams(filters, {
        page,
        limit: pageSize,
        userId,
        prefix: EVENT_FAMILIES.find((entry) => entry.value === filters.type)?.prefix,
        trace: traceCodeIn(filters.q),
        now: Date.now(),
      })
      return apiFetch<AuditPage>(`/api/admin/audit-events?${params}`)
    },
    retry: (count, error) => !(error instanceof ApiError && error.status === 400) && count < 2,
    placeholderData: keepPreviousData,
  })

  const change = (next: Partial<AuditFilters>) => setFilters({ ...filters, ...next })
  const clear = () => setFilters({ ...NO_AUDIT_FILTERS, reads: filters.reads })
  const filtered = filterKey !== JSON.stringify({ ...NO_AUDIT_FILTERS, reads: filters.reads })
  const queryError =
    query.error instanceof ApiError && query.error.status === 400
      ? { message: query.error.message, position: typeof (query.error.body as { position?: unknown } | null)?.position === 'number' ? ((query.error.body as { position: number }).position) : null }
      : null
  const events = query.data?.events ?? []
  // Only the full administrator may search all accounts. The others pick among the people in the pages they have seen.
  const candidates = useMemo(
    () => (superAdmin || userId ? undefined : peopleOf(queryClient.getQueriesData<AuditPage>({ queryKey: [keyPrefix, 'audit'] }).flatMap(([, seen]) => seen?.events ?? []))),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- a new page in the cache is a new query.data
    [superAdmin, userId, queryClient, keyPrefix, query.data],
  )
  const total = query.data?.total ?? 0
  const searching = advanced || Boolean(filters.q)

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center">
        <Pick label="이벤트 종류" value={filters.type} onChange={(value) => change({ type: value })}>
          <SelectItem value="all">모든 종류</SelectItem>
          {EVENT_FAMILIES.map((entry) => (
            <SelectItem key={entry.value} value={entry.value}>
              {entry.label}
            </SelectItem>
          ))}
        </Pick>
        <Pick label="결과" value={filters.result} onChange={(value) => change({ result: value })}>
          <SelectItem value="all">모든 결과</SelectItem>
          <SelectItem value="success">성공</SelectItem>
          <SelectItem value="failure">실패</SelectItem>
          <SelectItem value="started">시작</SelectItem>
        </Pick>
        <Pick label="기간" value={filters.range} onChange={(value) => change({ range: value })}>
          {AUDIT_RANGES.map((entry) => (
            <SelectItem key={entry.value} value={entry.value}>
              {entry.label}
            </SelectItem>
          ))}
        </Pick>
        {!userId ? (
          <>
            <PersonPicker
              value={person}
              candidates={candidates}
              onChange={(next) => {
                setPicked(next)
                change({ user: next?.id ?? '', role: 'any' })
              }}
              placeholder={candidates ? '기록에 나온 사용자' : '사용자로 거르기'}
              className="w-full sm:w-44"
            />
            {person ? (
              <Pick label="사용자 역할" value={filters.role} onChange={(value) => change({ role: value })}>
                <SelectItem value="any">행위자·대상</SelectItem>
                <SelectItem value="actor">행위자일 때</SelectItem>
                <SelectItem value="target">대상일 때</SelectItem>
              </Pick>
            ) : null}
          </>
        ) : null}
        <Button
          variant="ghost"
          size="sm"
          className="justify-self-start sm:ml-auto"
          aria-expanded={searching}
          // While a search is applied the field stays: hiding it would hide why the list is short.
          disabled={Boolean(filters.q)}
          onClick={() => setAdvanced(!advanced)}
        >
          <SlidersHorizontalIcon data-icon="inline-start" />
          고급 검색
        </Button>
        {filtered ? (
          <Button variant="outline" size="sm" className="justify-self-start" onClick={clear}>
            <XIcon data-icon="inline-start" />
            필터 지우기
          </Button>
        ) : null}
      </div>

      {searching ? (
        <QueryBar
          applied={filters.q}
          error={queryError}
          onApply={(text) => setFilters(traceCodeIn(text) && !looksLikeQuery(text) ? { ...NO_AUDIT_FILTERS, q: text } : { ...filters, q: text })}
        />
      ) : null}

      {/* What is left out is said where the list starts, with the way to bring it back. */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-ink-2">
        <span aria-live="polite">
          {filters.q ? '검색 결과에는 조회 기록도 들어 있어요.' : hidesReads(filters) ? '콘솔을 열 때 남는 조회 기록(목록·항목 읽기)은 숨겼어요.' : '조회 기록까지 모두 보여요.'}
        </span>
        {filters.q ? null : (
          <label className="flex items-center gap-2 max-md:min-h-10">
            조회 기록 보기
            <Switch checked={filters.reads} onCheckedChange={(reads) => change({ reads })} />
          </label>
        )}
      </div>

      {query.error && !queryError ? (
        <Alert variant="destructive">
          <AlertDescription>감사 로그를 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : queryError && !query.data ? null : query.isPending ? (
        <div className="flex flex-col gap-2">
          {Array.from({ length: 8 }, (_, index) => (
            <Skeleton key={index} className="h-11 rounded-md" />
          ))}
        </div>
      ) : events.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>조건에 맞는 이벤트가 없어요</EmptyTitle>
            <EmptyDescription>{filtered ? '필터를 바꾸거나 지워 보세요.' : '기록이 생기면 여기에 쌓여요.'}</EmptyDescription>
          </EmptyHeader>
          {filtered ? (
            <EmptyContent>
              <Button variant="outline" onClick={clear}>
                필터 지우기
              </Button>
            </EmptyContent>
          ) : null}
        </Empty>
      ) : (
        <>
          <div className={`transition-opacity ${query.isPlaceholderData ? 'opacity-60' : ''}`}>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-px">시각</TableHead>
                  <TableHead>이벤트</TableHead>
                  {userId ? null : (
                    <>
                      <TableHead className="max-md:hidden">행위자</TableHead>
                      <TableHead className="max-md:hidden">대상</TableHead>
                    </>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((event, index) => {
                  const day = formatDay(event.occurred_at)
                  // In one person's log only what someone else did to them needs a name.
                  const byOther = userId && event.target_user_id === userId && event.actor_user_id !== userId
                  return (
                    <Fragment key={event.id}>
                      {index === 0 || formatDay(events[index - 1]!.occurred_at) !== day ? (
                        <TableRow className="hover:bg-transparent">
                          <TableCell colSpan={userId ? 2 : 4} className="bg-tint py-1.5 text-xs font-medium text-ink-2">
                            {day}
                          </TableCell>
                        </TableRow>
                      ) : null}
                      <TableRow className="cursor-pointer" tabIndex={0} onClick={() => setOpen(event)} onKeyDown={(key) => key.key === 'Enter' && setOpen(event)}>
                        <TableCell className="w-px align-top whitespace-nowrap text-ink-3 tabular-nums" title={formatExact(event.occurred_at)}>
                          {formatTime(event.occurred_at)}
                        </TableCell>
                        <TableCell className="align-top whitespace-normal">
                          <span className="flex flex-wrap items-center gap-2">
                            <span className="font-medium break-all text-ink">{eventLabel(event.event_type)}</span>
                            {/* Most things succeed; only what did not is marked. */}
                            {event.outcome === 'failure' ? <Badge variant="destructive">실패</Badge> : null}
                            {event.outcome === 'started' ? <Badge variant="outline">시작</Badge> : null}
                          </span>
                          {userId ? (
                            <>
                              {/* In one person's log the group or app is still news; the person is not. */}
                              {event.resource ? (
                                <span className="block text-xs text-ink-2">
                                  <Thing resource={event.resource} />
                                </span>
                              ) : null}
                              {byOther ? <span className="block text-xs text-ink-3">{event.actor ? `${event.actor.name}이(가) 함` : '다른 사람이 함'}</span> : null}
                            </>
                          ) : (
                            <span className="block text-xs text-ink-2 md:hidden">
                              <Who id={event.actor_user_id} person={event.actor} />
                              {hasObject(event) ? (
                                <>
                                  {' → '}
                                  {event.target && event.target_user_id !== event.actor_user_id ? `${event.target.name}${event.resource ? ' · ' : ''}` : null}
                                  {event.resource ? <Thing resource={event.resource} /> : event.target ? null : <Who id={event.target_user_id} person={null} />}
                                </>
                              ) : null}
                            </span>
                          )}
                        </TableCell>
                        {userId ? null : (
                          <>
                            <TableCell className="align-top text-ink max-md:hidden">
                              <Who id={event.actor_user_id} person={event.actor} />
                            </TableCell>
                            <TableCell className="align-top text-ink max-md:hidden">
                              <About event={event} />
                            </TableCell>
                          </>
                        )}
                      </TableRow>
                    </Fragment>
                  )
                })}
              </TableBody>
            </Table>
          </div>
          <Paginator
            page={page}
            pageSize={pageSize}
            total={total}
            onPage={setPage}
            onPageSize={(size) => {
              setPageSize(size)
              setPage(1)
            }}
          />
        </>
      )}
      <AuditDetail
        event={open}
        onClose={() => setOpen(null)}
        onTrace={(code) => {
          setOpen(null)
          setFilters({ ...NO_AUDIT_FILTERS, q: code })
        }}
      />
    </div>
  )
}
