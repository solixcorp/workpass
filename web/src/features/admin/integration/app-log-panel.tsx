import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useDeferredValue, useState } from 'react'
import { Paginator } from '@/components/paginator'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime, formatWhen } from '@/lib/format'
import { methodLabel, outcomeOf, refusalOf } from './app-usage-labels'
import { Place, RecordingEmpty, type UsageEvent } from './app-usage-parts'

const KINDS = [['all', '모든 활동'], ['opening', '앱 열기'], ['authorization', '로그인 승인'], ['issuance', '로그인 성공'], ['autofill', '자동 입력'], ['refused', '거절됨']] as const
const SIZES = [20, 50, 100]
const COLUMNS = 'md:grid-cols-[7.5rem_minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1.2fr)_minmax(0,1.2fr)]'

/** Everything that happened with the app, newest first, page by page. */
export function AppLogPanel({ slug, openPerson }: { slug: string; openPerson: (id: string) => void }) {
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('all')
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(SIZES[0]!)
  const query = useDeferredValue(search.trim())
  const log = useQuery({
    queryKey: ['admin', 'application-usage', slug, 'log', page, size, kind, query],
    queryFn: ({ signal }) => apiFetch<{ events: UsageEvent[]; total: number }>(
      `/api/admin/applications/${encodeURIComponent(slug)}/log?${new URLSearchParams({ page: String(page), size: String(size), q: query, ...(kind === 'all' ? {} : { kind }) })}`, { signal }),
    placeholderData: keepPreviousData,
  })
  const filtered = query !== '' || kind !== 'all'
  if (log.error) {
    return <p className="py-5 text-sm text-ink-2">{log.error instanceof ApiError && log.error.status === 403 ? '사용자별 기록을 볼 수 있는 권한이 없어요.' : '로그를 불러오지 못했어요.'}</p>
  }
  return (
    <div className="min-w-0 space-y-3 pb-6">
      <div className="flex flex-wrap gap-2">
        <Select value={kind} onValueChange={(value) => { setKind(value); setPage(1) }}>
          <SelectTrigger aria-label="활동 종류" className="w-36"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectGroup>{KINDS.map(([value, label]) => <SelectItem key={value} value={value}>{label}</SelectItem>)}</SelectGroup>
          </SelectContent>
        </Select>
        <Input type="search" aria-label="이름이나 이메일로 찾기" placeholder="이름이나 이메일로 찾기" value={search}
          className="min-w-0 flex-1 sm:max-w-56" onChange={(event) => { setSearch(event.target.value); setPage(1) }} />
      </div>
      {!log.data ? <Skeleton className="h-64 w-full" aria-label="로그를 불러오고 있어요" /> : log.data.events.length ? (
        <>
          <div role="table" aria-label="앱 로그" className="border-y">
            <div role="row" className={`hidden gap-3 border-b px-2 py-2 text-xs text-ink-3 md:grid ${COLUMNS}`}>
              {['시각', '사용자', '활동', '기기', '장소'].map((item) => <span key={item} role="columnheader">{item}</span>)}
            </div>
            {log.data.events.map((event) => (
              <div role="row" key={event.id} className={`grid min-w-0 gap-1 border-b px-2 py-2.5 text-sm last:border-b-0 md:gap-3 ${COLUMNS}`}>
                <div role="cell" className="text-ink-2 max-md:text-xs"><time dateTime={event.at} title={formatDateTime(event.at)}>{formatWhen(event.at)}</time></div>
                <div role="cell" className="min-w-0 wrap-anywhere">
                  <button type="button" className="text-left font-medium underline-offset-3 hover:underline" onClick={() => openPerson(event.userId)}>{event.name || event.email}</button>
                  {event.name ? <div className="text-xs text-ink-3">{event.email}</div> : null}
                </div>
                <div role="cell" className="min-w-0 wrap-anywhere">
                  <span className={event.reason ? 'font-medium text-danger-text' : 'text-ink'}>{outcomeOf(event)}</span>
                  {event.reason ? <div className="text-xs text-ink-2">{refusalOf(event.reason)}</div> : event.method ? <div className="text-xs text-ink-3">{methodLabel(event.method)}</div> : null}
                </div>
                <div role="cell" className="min-w-0 wrap-anywhere text-ink-2 max-md:text-xs">{event.device || <span className="text-ink-3">기기 기록 없음</span>}</div>
                <div role="cell" className="min-w-0 text-ink-2 max-md:text-xs"><Place event={event} /></div>
              </div>
            ))}
          </div>
          <Paginator page={page} pageSize={size} total={log.data.total} onPage={setPage} sizes={SIZES} onPageSize={(next) => { setSize(next); setPage(1) }} />
        </>
      ) : filtered ? <p className="border-y py-3 text-sm text-ink-2">조건에 맞는 기록이 없어요.</p> : (
        <RecordingEmpty>앱을 열거나 로그인한 기록과 거절된 이유가 여기에 표시돼요.</RecordingEmpty>
      )}
    </div>
  )
}
