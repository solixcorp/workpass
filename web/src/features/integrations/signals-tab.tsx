import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Paginator } from '@/components/paginator'
import { Badge, type BadgeVariant } from '@/components/ui/badge'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ListState, SectionHeading } from './hub-parts'
import { ServerFeatures } from './server-features'
import type { Paged, SignalEvent, Stream } from './types'

const DIRECTION = { sender: '보냄', receiver: '받음' } as const
const STATE: Record<string, { label: string; variant: BadgeVariant }> = {
  delivered: { label: '전달됨', variant: 'success' },
  processed: { label: '처리됨', variant: 'success' },
  pending: { label: '대기', variant: 'info' },
  retry: { label: '다시 시도 중', variant: 'warning' },
  failed: { label: '실패', variant: 'destructive' },
  abandoned: { label: '포기함', variant: 'destructive' },
}

/** Shared Signals streams and the events that passed through them. */
export function SignalsTab() {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  const streams = useQuery({ queryKey: ['admin', 'integrations', 'streams'], queryFn: () => apiFetch<{ streams: Stream[] }>('/api/admin/ssf/streams') })
  const events = useQuery({
    queryKey: ['admin', 'integrations', 'events', page, pageSize],
    queryFn: () => apiFetch<Paged<'events', SignalEvent>>(`/api/admin/ssf/events?page=${page}&limit=${pageSize}`),
    placeholderData: keepPreviousData,
  })
  return (
    <div className="flex flex-col gap-10">
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="보안 이벤트 교환 (SSF)"
          description="세션이 끊기거나 계정이 위험해지면 연결된 시스템과 서로 알려요. 켜고 끄기와 상대 등록은 서버 관리자가 하고, 여기서는 상태와 기록을 봐요."
        />
        <ServerFeatures tab="signals" />
        <ListState
          query={streams}
          failed="연결 목록을 불러오지 못했어요."
          empty={streams.data?.streams.length === 0}
          emptyTitle="연결된 시스템이 없어요"
          emptyDescription="서버 관리자가 상대를 등록하면 여기에 보여요."
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>상대</TableHead>
                <TableHead>방향</TableHead>
                <TableHead>상태</TableHead>
                <TableHead>전달 / 실패</TableHead>
                <TableHead>마지막 이벤트</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {streams.data?.streams.map((stream) => (
                <TableRow key={`${stream.direction}-${stream.id}`}>
                  <TableCell>
                    <div className="flex flex-col">
                      <span className="font-medium text-ink">{(stream.direction === 'sender' ? stream.endpointHost : null) ?? stream.id}</span>
                      {stream.direction === 'sender' && stream.endpointHost ? <span className="font-mono text-xs text-ink-3">{stream.id}</span> : null}
                    </div>
                  </TableCell>
                  <TableCell className="text-ink-2">{DIRECTION[stream.direction]}</TableCell>
                  <TableCell>
                    <Badge variant={stream.status === 'enabled' ? 'success' : 'outline'}>{stream.status === 'enabled' ? '켜짐' : '꺼짐'}</Badge>
                  </TableCell>
                  <TableCell className="text-ink-2 tabular-nums">
                    {stream.eventsDelivered === null ? '—' : `${stream.eventsDelivered} / ${stream.eventsFailed ?? 0}`}
                  </TableCell>
                  <TableCell className="text-ink-2 tabular-nums">{formatDateTime(stream.lastEventAt)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {streams.data?.streams.length === 0 && events.data?.total === 0 ? null : (
      <section className="flex flex-col gap-4">
        <SectionHeading title="최근 이벤트" description="보낸 이벤트와 받은 이벤트를 최근 것부터 보여요." />
        <ListState
          query={events}
          failed="이벤트를 불러오지 못했어요."
          empty={events.data?.events.length === 0}
          emptyTitle="주고받은 이벤트가 없어요"
          emptyDescription="연결된 시스템과 이벤트를 주고받으면 여기에 남아요."
        >
          <Table className={events.isPlaceholderData ? 'opacity-60' : undefined}>
            <TableHeader>
              <TableRow>
                <TableHead>시각</TableHead>
                <TableHead>상대</TableHead>
                <TableHead>방향</TableHead>
                <TableHead>결과</TableHead>
                <TableHead>시도</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {events.data?.events.map((event) => {
                const state = STATE[event.state] ?? { label: event.state, variant: 'outline' as const }
                return (
                  <TableRow key={`${event.direction}-${event.streamId}-${event.id}`}>
                    <TableCell className="text-ink-2 tabular-nums">{formatDateTime(event.occurredAt)}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {streams.data?.streams.find((stream) => stream.id === event.streamId && stream.direction === 'sender' && event.direction === 'sender')?.endpointHost ?? event.streamId}
                    </TableCell>
                    <TableCell className="text-ink-2">{DIRECTION[event.direction]}</TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        <Badge variant={state.variant}>{state.label}</Badge>
                        {event.httpStatus ? <span className="text-xs text-ink-3 tabular-nums">HTTP {event.httpStatus}</span> : null}
                      </div>
                    </TableCell>
                    <TableCell className="text-ink-2 tabular-nums">{event.attempts === null ? '—' : `${event.attempts}번`}</TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <Paginator
            page={page}
            pageSize={pageSize}
            total={events.data?.total ?? 0}
            onPage={setPage}
            onPageSize={(size) => {
              setPageSize(size)
              setPage(1)
            }}
          />
        </ListState>
      </section>
      )}
    </div>
  )
}
