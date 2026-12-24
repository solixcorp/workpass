import { Link } from '@tanstack/react-router'
import { CopyIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { eventLabel } from '@/lib/audit-labels'
import { formatExact } from '@/lib/format'
import { requestFailureOf } from '@/lib/trace-search'
import { placeOf, RESOURCE_KIND_LABELS, resourceText, type AuditEvent, type Person } from './types'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-ink-3">{label}</dt>
      <dd className="min-w-0 break-all text-ink">{children}</dd>
    </>
  )
}

function PersonRow({ id, person }: { id: string | null; person: Person }) {
  if (!id) return <span className="text-ink-3">없음</span>
  if (!person) return <span className="font-mono text-xs">{id}</span>
  return (
    <Link to="/admin/users/$id" params={{ id }} className="flex flex-col hover:underline">
      <span className="font-medium text-ink">{person.name}</span>
      <span className="text-xs text-ink-3">{person.email}</span>
    </Link>
  )
}

/** The recorded context, indented; text that is not JSON is shown as it is. */
function prettyContext(raw: string | null): string | null {
  if (!raw) return null
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
  }
}

function Copyable({ text, label, done }: { text: string; label: string; done: string }) {
  return (
    <span className="flex items-center gap-2">
      <span className="font-mono text-xs">{text}</span>
      <Button
        variant="ghost"
        size="icon-xs"
        aria-label={label}
        onClick={() => void navigator.clipboard.writeText(text).then(() => toast.success(done), () => toast.error('복사하지 못했어요.'))}
      >
        <CopyIcon />
      </Button>
    </span>
  )
}

/** One event in full, opened from a row of the log. */
export function AuditDetail({ event, onClose, onTrace }: { event: AuditEvent | null; onClose: () => void; onTrace: (code: string) => void }) {
  const failure = event?.event_type === 'system.request.failed' ? requestFailureOf(event.event_context) : null
  const context = event ? prettyContext(event.event_context) : null
  return (
    <Sheet open={event !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        {event ? (
          <>
            <SheetHeader>
              <SheetTitle>{eventLabel(event.event_type)}</SheetTitle>
              <SheetDescription className="font-mono text-xs">{event.event_type}</SheetDescription>
            </SheetHeader>
            <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 px-5 pb-6 text-[13px]">
              <Row label="시각">{formatExact(event.occurred_at)}</Row>
              <Row label="결과">
                <Badge variant={event.outcome === 'failure' ? 'destructive' : event.outcome === 'success' ? 'secondary' : 'outline'}>
                  {event.outcome === 'success' ? '성공' : event.outcome === 'failure' ? '실패' : '시작'}
                </Badge>
              </Row>
              {failure ? (
                <Row label="원인">
                  <span className="flex flex-col gap-0.5 break-keep">
                    <span className="font-medium text-danger-text">{failure.cause}</span>
                    <span className="font-mono text-xs break-all text-ink-3">{[failure.status ? `HTTP ${failure.status}` : null, failure.errorName, failure.reason].filter(Boolean).join(' · ')}</span>
                  </span>
                </Row>
              ) : null}
              {event.traceId ? (
                <Row label="추적 코드">
                  <span className="flex flex-col items-start gap-1">
                    <Copyable text={event.traceId} label="추적 코드 복사" done="추적 코드를 복사했어요." />
                    <Button variant="outline" size="xs" onClick={() => onTrace(event.traceId!)}>
                      같은 요청의 기록 모두 보기
                    </Button>
                  </span>
                </Row>
              ) : null}
              {failure?.cfRay ? (
                <Row label="Cloudflare Ray">
                  <Copyable text={failure.cfRay} label="Cloudflare Ray ID 복사" done="Ray ID를 복사했어요." />
                </Row>
              ) : null}
              <Row label="행위자">
                <PersonRow id={event.actor_user_id} person={event.actor} />
              </Row>
              {event.resource ? (
                <Row label={RESOURCE_KIND_LABELS[event.resource.kind]}>
                  <span className="flex flex-col">
                    <span className="font-medium text-ink">{resourceText(event.resource)}</span>
                    {event.resource.id ? <span className="font-mono text-xs text-ink-3">{event.resource.id}</span> : null}
                  </span>
                </Row>
              ) : null}
              {/* Where the event was about a thing and no person, the line above is its object. */}
              {event.resource && !event.target ? null : (
                <Row label="대상">
                  <PersonRow id={event.target_user_id} person={event.target} />
                </Row>
              )}
              <Row label="IP">{event.client_ip ?? '기록 없음'}</Row>
              <Row label="위치">
                {placeOf(event.client_geo) ? (
                  <span className="flex flex-col gap-0.5">
                    <span>{placeOf(event.client_geo)}</span>
                    {event.client_geo?.asn ? <span className="text-xs text-ink-3">네트워크 AS{event.client_geo.asn.replace(/^AS/i, '')}</span> : null}
                  </span>
                ) : (
                  <span className="text-ink-3">기록 없음 (위치 기록을 켜기 전의 이벤트이거나 서버가 위치를 알려 주지 않았어요)</span>
                )}
              </Row>
              <Row label="요청 경로">
                <span className="font-mono text-xs">{event.request_path}</span>
              </Row>
              <Row label="이벤트 ID">
                <Copyable text={event.id} label="이벤트 ID 복사" done="ID를 복사했어요." />
              </Row>
              <dt className="col-span-2 mt-2 text-ink-3">기록된 상세 내용</dt>
              <dd className="col-span-2 min-w-0">
                {context ? <pre className="max-h-80 overflow-auto rounded-md bg-tint p-3 font-mono text-xs leading-relaxed">{context}</pre> : <span className="text-ink-3">추가로 기록된 내용이 없어요.</span>}
              </dd>
            </dl>
          </>
        ) : null}
      </SheetContent>
    </Sheet>
  )
}
