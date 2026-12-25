import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useDeferredValue, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { apiFetch } from '@/lib/api'
import { formatWhen } from '@/lib/format'
import { AppPersonDialog } from './app-usage-person'
import { Channels, EventList, Place, RecordingEmpty, UsageSection, type DisclosureSummary, type Usage } from './app-usage-parts'
import { methodLabel } from './app-usage-labels'

export function AppUsagePanel({ slug, bookmark, linkedPerson, clearLinkedPerson }: {
  slug: string
  bookmark: boolean
  linkedPerson?: string
  clearLinkedPerson: () => void
}) {
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<string>()
  const query = useDeferredValue(search.trim())
  const base = `/api/admin/applications/${encodeURIComponent(slug)}`
  const usage = useQuery({
    queryKey: ['admin', 'application-usage', slug, page, query],
    queryFn: ({ signal }) => apiFetch<Usage>(`${base}/usage?${new URLSearchParams({ page: String(page), q: query })}`, { signal }),
    placeholderData: keepPreviousData,
  })
  const disclosure = useQuery({
    queryKey: ['admin', 'application-disclosures', slug],
    queryFn: () => apiFetch<DisclosureSummary>(`${base}/disclosures`),
  })
  const data = usage.data
  const counts = data?.totals
  const person = selected ?? linkedPerson
  if (usage.isPending) return <Skeleton className="h-36 w-full" aria-label="앱 사용 기록을 불러오고 있어요" />
  if (!data || !counts) return <p className="py-5 text-sm text-danger-text">앱 사용 기록을 불러오지 못했어요.</p>

  return (
    <div className="min-w-0 space-y-7 pb-6">
      <dl className="grid auto-cols-fr grid-flow-col divide-x border-y py-3">
        <Fact label="최근 30일 사용자" value={`${counts.people30.toLocaleString('ko-KR')}명`} detail={`최근 7일 ${counts.people7.toLocaleString('ko-KR')}명`} />
        <Fact label={bookmark ? '30일간 포털 열기' : '최근 30일 로그인'} value={`${(bookmark ? counts.openings30 : counts.signIns30).toLocaleString('ko-KR')}번`} />
        {data.visibility.people ? <Fact label="마지막 사용" value={counts.lastAt ? formatWhen(counts.lastAt) : '기록 없음'} /> : null}
      </dl>

      <UsageSection title="앱에 넘긴 정보">
        {disclosure.isPending ? <Skeleton className="h-10 w-full" /> : disclosure.error ? (
          <p className="text-sm text-danger-text">전달한 정보를 불러오지 못했어요.</p>
        ) : disclosure.data?.fields.length ? (
          <Channels fields={disclosure.data.fields} />
        ) : <RecordingEmpty>{bookmark ? '포털에서 링크를 열 때는 사용자 정보를 보내지 않아요. 계정 동기화에서 정보를 보내면 여기에 표시돼요.' : '앱에 실제로 보낸 항목이 여기에 표시돼요.'}</RecordingEmpty>}
      </UsageSection>

      {data.visibility.people ? (
        <>
          <UsageSection title="사용자" action={(
            <Input type="search" aria-label="이름이나 이메일로 찾기" placeholder="이름이나 이메일로 찾기" value={search}
              className="w-full sm:w-56" onChange={(event) => { setSearch(event.target.value); setPage(1) }} />
          )}>
            {data.people.length ? (
              <div role="table" aria-label="앱 사용자" className="border-y">
                <div role="row" className="hidden grid-cols-[minmax(0,1.4fr)_repeat(3,minmax(0,1fr))_4rem] gap-3 border-b px-2 py-2 text-xs text-ink-3 md:grid">
                  {['사용자', '마지막 사용', '기기', '장소', '사용 횟수'].map((item) => <span key={item} role="columnheader" className="last:text-right">{item}</span>)}
                </div>
                {data.people.map((row) => (
                  <div role="row" key={row.id} className="relative grid min-w-0 gap-1 border-b px-2 py-3 text-sm last:border-b-0 hover:bg-muted/35 md:grid-cols-[minmax(0,1.4fr)_repeat(3,minmax(0,1fr))_4rem] md:items-start md:gap-3">
                    <div role="cell" className="min-w-0 wrap-anywhere">
                      <button type="button" onClick={() => setSelected(row.id)} aria-haspopup="dialog" className="text-left font-medium underline-offset-3 after:absolute after:inset-0 hover:underline">
                        {row.name || row.email}
                      </button>
                      {row.name ? <div className="text-xs text-ink-3">{row.email}</div> : null}
                    </div>
                    <div role="cell" className="min-w-0 wrap-anywhere text-ink-2">
                      {row.lastAt ? formatWhen(row.lastAt) : '사용 기록 없음'}{row.method ? <span className="text-xs text-ink-3 md:block"><span className="md:hidden"> · </span>{methodLabel(row.method)}</span> : null}
                    </div>
                    <div role="cell" className="min-w-0 wrap-anywhere text-ink-2 max-md:text-xs">{row.device || '기기 기록 없음'}</div>
                    <div role="cell" className="relative z-1 min-w-0 text-ink-2 max-md:text-xs"><Place event={row} /></div>
                    <div role="cell" className="text-right tabular-nums text-ink-2 max-md:text-left max-md:text-xs">{row.count.toLocaleString('ko-KR')}번</div>
                  </div>
                ))}
              </div>
            ) : query ? <p className="border-y py-3 text-sm text-ink-2">검색에 맞는 사용자가 없어요.</p> : (
              <RecordingEmpty>{bookmark ? '포털에서 이 링크를 연 사용자가 여기에 표시돼요.' : '이 앱을 사용한 사용자와 마지막 사용 시각, 기기, 장소가 여기에 표시돼요.'}</RecordingEmpty>
            )}
            {page > 1 || data.hasMore ? <div className="flex items-center justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setPage(page - 1)} disabled={page === 1}>이전</Button>
              <span className="px-1 text-xs tabular-nums text-ink-2">{page}쪽</span>
              <Button variant="outline" size="sm" onClick={() => setPage(page + 1)} disabled={!data.hasMore}>다음</Button>
            </div> : null}
          </UsageSection>
          <UsageSection title="최근 활동">
            <EventList events={data.events} showPerson />
          </UsageSection>
        </>
      ) : null}
      {person && data.visibility.people ? (
        <AppPersonDialog key={person} slug={slug} id={person} visibility={data.visibility} onClose={() => {
          setSelected(undefined)
          if (linkedPerson) clearLinkedPerson()
        }} />
      ) : null}
    </div>
  )
}

function Fact({ label, value, detail }: { label: string; value: string; detail?: string }) {
  return <div className="min-w-0 px-2.5 first:pl-0 sm:px-4">
    <dt className="text-xs text-ink-2">{label}</dt>
    <dd className="mt-1 wrap-anywhere text-sm font-semibold tabular-nums sm:text-base">{value}</dd>
    {detail ? <dd className="mt-0.5 text-xs text-ink-3">{detail}</dd> : null}
  </div>
}
