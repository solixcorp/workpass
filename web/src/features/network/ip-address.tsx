import { Link } from '@tanstack/react-router'
import { HoverCard } from 'radix-ui'
import { useRef, useState, type RefObject, type SyntheticEvent } from 'react'
import { cn } from 'cn'
import { Flagged } from '@/components/country-flag'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { POPOVER_SURFACE } from '@/components/ui/surfaces'
import { useAdminAccess } from '@/lib/use-admin-access'
import { AddressReportView } from './address-body'
import { ScoreRing } from './address-cards'
import { ageText, countryName, firstAnswer, looksPublic, notableFlags, snapshotOfLookup, typeLabel } from './labels'
import { addressPath, useAddressReport, useAddressSummary } from './network-data'
import type { AddressSummary } from './types'

const TEXT = 'font-mono text-[0.95em] tabular-nums'
const stop = (event: SyntheticEvent) => event.stopPropagation()

/**
 * An IP address wherever an administrator sees one. A public address is a button: hovering or focusing
 * it shows what we keep about it, pressing it opens all of it (asking ip.net.coffee only for what is
 * missing or old). Rows that open on a click stay closed: events stop here, also those from the popups.
 * An internal address, or a role that may not read addresses, is plain text.
 */
export function IpAddress({ ip, className }: { ip: string | null | undefined; className?: string }) {
  const { can } = useAdminAccess()
  const value = ip?.trim()
  if (!value) return <span className={cn('text-ink-3', className)}>기록 없음</span>
  if (!looksPublic(value)) return <span className={cn(TEXT, className)} title="내부 주소라 조회하지 않아요">{value}</span>
  if (!can('GET', addressPath(value))) return <span className={cn(TEXT, className)}>{value}</span>
  return <PublicAddress ip={value} className={className} />
}

function PublicAddress({ ip, className }: { ip: string; className?: string }) {
  const [hovering, setHovering] = useState(false)
  const [open, setOpen] = useState(false)
  const button = useRef<HTMLButtonElement>(null)
  const summary = useAddressSummary(ip, true)
  return (
    <>
      <HoverCard.Root open={hovering && !open} onOpenChange={setHovering} openDelay={400} closeDelay={150}>
        <HoverCard.Trigger asChild>
          <button
            ref={button}
            type="button"
            aria-label={`${ip} 주소 정보 보기`}
            aria-haspopup="dialog"
            className={cn(
              TEXT,
              'inline cursor-pointer rounded-sm p-0 text-left text-inherit underline decoration-ink-4 decoration-dotted underline-offset-[3px] outline-none transition-colors hover:decoration-ink-2 hover:decoration-solid focus-visible:shadow-(--focus-ring)',
              className,
            )}
            onClick={(event) => {
              event.stopPropagation()
              setHovering(false)
              setOpen(true)
            }}
            onKeyDown={stop}
          >
            {ip}
          </button>
        </HoverCard.Trigger>
        <HoverCard.Portal>
          <HoverCard.Content
            side="top"
            align="start"
            sideOffset={6}
            collisionPadding={8}
            className={cn(POPOVER_SURFACE, 'w-80 max-w-[calc(100vw-16px)] p-3.5 text-[13px]')}
            onClick={stop}
          >
            <Summary ip={ip} summary={summary.data} pending={summary.isPending} failed={summary.isError} />
          </HoverCard.Content>
        </HoverCard.Portal>
      </HoverCard.Root>
      {/* React passes events from a portal up its own tree: they stop here, not at the row. */}
      <span className="contents" onClick={stop} onKeyDown={stop} onPointerDown={stop}>
        {open ? <AddressDialog ip={ip} onClose={() => setOpen(false)} back={button} /> : null}
      </span>
    </>
  )
}

/** The short card: where, whose, what kind, anything that stands out, how old, who came from it. */
export function Summary({ ip, summary, pending, failed }: { ip: string; summary: AddressSummary | null | undefined; pending: boolean; failed: boolean }) {
  if (pending) {
    return (
      <div className="flex flex-col gap-2" aria-busy="true">
        <Skeleton className="h-4 w-3/4 rounded" />
        <Skeleton className="h-4 w-1/2 rounded" />
      </div>
    )
  }
  if (failed) return <p className="text-ink-2">정보를 불러오지 못했어요. 누르면 다시 확인해요.</p>
  if (!summary) return <p className="text-ink-2">우리 기록에 없는 주소라 조회하지 않아요.</p>
  const people = summary.signIns ? `로그인 ${summary.signIns.toLocaleString('ko-KR')}번 · ${summary.people.toLocaleString('ko-KR')}명` : '이 주소로 로그인한 기록은 없어요'
  const lookup = summary.lookup
  if (!lookup) {
    return (
      <div className="flex flex-col gap-1.5">
        <p className="font-mono text-xs text-ink-3">{ip}</p>
        <p className="text-ink">아직 조회하지 않은 주소예요. 누르면 확인해요.</p>
        <p className="text-xs text-ink-3">{people}</p>
      </div>
    )
  }
  const place = [lookup.city, lookup.region, countryName(lookup.countryCode)].filter(Boolean).join(', ')
  const notes = notableFlags(lookup.flags)
  const listed = summary.blocklists?.listed ?? 0
  if (listed) notes.push(`차단 목록 ${listed}곳`)
  const type = typeLabel(lookup.type)
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-start justify-between gap-3">
        <p className="font-mono text-xs text-ink-3">{ip}</p>
        {lookup.trustScore !== null ? <ScoreRing score={lookup.trustScore} className="-mb-6 size-11 text-[11px]" /> : null}
      </div>
      {place ? <p className="text-ink"><Flagged code={lookup.countryCode}>{place}</Flagged></p> : null}
      <p className="text-ink">
        {[lookup.provider, lookup.asn ? `AS${lookup.asn}` : null].filter(Boolean).join(' · ') || '통신사 알 수 없음'}
      </p>
      {type ? <p className="text-ink-2">{type}</p> : null}
      <p className={notes.length ? 'font-medium text-danger-text' : 'text-ok-text'}>{notes.length ? notes.join(' · ') : '눈에 띄는 점이 없어요'}</p>
      <p className="text-xs text-ink-3">
        {[summary.lookupAt ? `${ageText(summary.lookupAt)} 확인${summary.lookupFresh ? '' : ' · 지난 정보'}` : null, people].filter(Boolean).join(' · ')}
      </p>
    </div>
  )
}

/** All of it, over whatever is open: Escape closes this one only, and focus goes back to the address. */
function AddressDialog({ ip, onClose, back }: { ip: string; onClose: () => void; back: RefObject<HTMLButtonElement | null> }) {
  const report = useAddressReport(ip).data
  const answer = report
    ? firstAnswer(snapshotOfLookup(report.sections.lookup.data), report.sections.dnsbl.data?.supported ? report.sections.dnsbl.data.counts.listed : 0)
      ?? (report.checking.length ? '이 주소를 확인하고 있어요.' : '아직 이 주소의 정보를 받지 못했어요.')
    : '주소 정보를 불러오고 있어요.'
  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent
        className="sm:max-w-2xl"
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          back.current?.focus()
        }}
      >
        <DialogHeader>
          <DialogTitle className="font-mono text-lg">{ip}</DialogTitle>
          <DialogDescription className="text-[15px] text-pretty text-ink">{answer}</DialogDescription>
        </DialogHeader>
        <AddressReportView ip={ip} headless />
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
          <Button asChild>
            <Link to="/admin/network/$ip" params={{ ip }} onClick={onClose}>전체 화면으로 보기</Link>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
