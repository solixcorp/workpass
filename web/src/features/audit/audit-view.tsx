import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { SlidersHorizontalIcon, XIcon } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { EVENT_FAMILIES } from '@/lib/audit-labels'
import { formatDay, formatExact, formatTime } from '@/lib/format'
import { traceCodeIn } from '@/lib/trace-search'
import { useAdminAccess } from '@/lib/use-admin-access'
import { AuditDetail } from './audit-detail'
import { AuditEventDevice, AuditEventNetwork, AuditEventOrigin } from './event-parts'
import { PersonPicker, type PickedPerson } from './person-picker'
import { QueryBar } from './query-bar'
import { auditHeading, generatedId, ORIGIN_LABELS, peopleOf, resourceText, type AuditEvent, type AuditPage } from './types'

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

const RESULT = { success: '성공', failure: '실패', started: '시작' }

function about(event: AuditEvent, userId?: string): string {
  const origin = event.origin?.kind
  const actor = event.actor_user_id !== userId && (!origin || origin === 'person' || origin === 'unknown') ? event.actor?.name : null
  const targetId = event.target_user_id
  const target = targetId && targetId !== event.actor_user_id ? event.target?.name ?? (!event.resource && !generatedId(targetId) ? targetId : null) : null
  return [...new Set([actor, target, event.resource ? resourceText(event.resource) : null].filter(Boolean))].join(' · ')
}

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
  const changeOrigin = (origin: string) => {
    const { origin: _origin, ...rest } = filters
    setFilters(origin === 'all' ? rest : { ...rest, origin })
  }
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
        <Pick label="누가 했는지" value={filters.origin ?? 'all'} onChange={changeOrigin}>
          <SelectItem value="all">누가 했는지</SelectItem>
          {Object.entries(ORIGIN_LABELS).map(([value, label]) => <SelectItem key={value} value={value}>{label}</SelectItem>)}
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
          key={filters.q}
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
          <div className={`@container min-w-0 transition-opacity ${query.isPlaceholderData ? 'opacity-60' : ''}`}>
            <Table className="w-full table-fixed @max-[720px]:block">
              <TableHeader className="@max-[720px]:sr-only">
                <TableRow>
                  <TableHead className="w-[39%]">시각 · 이벤트</TableHead>
                  <TableHead className="w-[16%]">누가</TableHead>
                  <TableHead className="w-[22%]">기기</TableHead>
                  <TableHead>접속한 곳</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody className="@max-[720px]:block">
                {events.map((event, index) => {
                  const day = formatDay(event.occurred_at)
                  const description = about(event, userId)
                  return (
                    <Fragment key={event.id}>
                      {index === 0 || formatDay(events[index - 1]!.occurred_at) !== day ? (
                        <TableRow className="hover:bg-transparent @max-[720px]:block">
                          <TableCell colSpan={4} className="bg-tint py-1.5 text-xs font-medium text-ink-2 @max-[720px]:block">
                            {day}
                          </TableCell>
                        </TableRow>
                      ) : null}
                      <TableRow className="cursor-pointer @max-[720px]:grid @max-[720px]:grid-cols-2 @max-[720px]:py-2" onClick={() => setOpen(event)}>
                        <TableCell className="min-w-0 align-top whitespace-normal @max-[720px]:col-span-2 @max-[720px]:py-1">
                          <button type="button" className="flex max-w-full cursor-pointer flex-wrap items-baseline gap-x-2 rounded-sm text-left focus-visible:outline-2 focus-visible:outline-offset-2" onClick={(click) => { click.stopPropagation(); setOpen(event) }}>
                            <time className="text-xs text-ink-3 tabular-nums" dateTime={event.occurred_at} title={formatExact(event.occurred_at)}>{formatTime(event.occurred_at)}</time>
                            <span className="font-medium wrap-anywhere">{auditHeading(event.event_type)}</span>
                            <span className={event.outcome === 'failure' ? 'rounded-sm border border-current px-1 text-xs font-semibold' : 'text-xs text-ink-3'}>{RESULT[event.outcome]}</span>
                          </button>
                          {description ? <div className="mt-0.5 text-xs wrap-anywhere text-ink-2 @max-[720px]:hidden">{description}</div> : null}
                        </TableCell>
                        <TableCell className="min-w-0 align-top whitespace-normal @max-[720px]:col-span-2 @max-[720px]:py-1 @max-[720px]:text-xs">
                          {description ? <span className="wrap-anywhere text-ink-2 @[720px]:hidden">{description} · </span> : null}
                          <span className="sr-only @[720px]:hidden">누가 </span><AuditEventOrigin event={event} />
                        </TableCell>
                        <TableCell className="min-w-0 align-top whitespace-normal @max-[720px]:py-1 @max-[720px]:text-xs">
                          <span className="sr-only @[720px]:hidden">기기</span><AuditEventDevice event={event} />
                        </TableCell>
                        <TableCell className="min-w-0 align-top whitespace-normal @max-[720px]:py-1 @max-[720px]:text-xs">
                          <span className="sr-only @[720px]:hidden">접속한 곳</span><AuditEventNetwork event={event} />
                        </TableCell>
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
