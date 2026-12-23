import { useQuery } from '@tanstack/react-query'
import { HandHelpingIcon, SearchIcon, XIcon } from 'lucide-react'
import { useRef, useState, type FormEvent } from 'react'
import { Alert, AlertAction, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { RequestAppDialog } from '@/features/me/request-app-dialog'
import { applicationsQuery, sessionQuery, type PortalApplication } from '@/lib/queries'
import { findApplications, groupApplications, monogram, SEARCH_FROM } from './launcher'

/** Three tiles on a phone, then as many 136px ones as fit (six on a desktop). The tiles' own padding hangs
    outside the column, so the icons line up with the page title. */
const GRID = '-mx-3 grid grid-cols-3 gap-y-2 sm:grid-cols-[repeat(auto-fill,minmax(136px,1fr))] sm:gap-x-1'
const TILE = 'flex h-full min-w-0 flex-col items-start gap-2.5 rounded-lg p-3'

function AppIcon({ application }: { application: PortalApplication }) {
  const [broken, setBroken] = useState(false)
  return (
    <span className="relative flex size-14 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-surface-2 text-xl font-medium text-ink-2 after:absolute after:inset-0 after:rounded-[inherit] after:shadow-[inset_0_0_0_1px_var(--border)] has-[img]:bg-transparent">
      {application.icon && !broken ? (
        <img src={application.icon} alt="" className="size-full object-contain" onError={() => setBroken(true)} />
      ) : (
        <span aria-hidden="true">{monogram(application.name)}</span>
      )}
    </span>
  )
}

/** One app: its icon with the name under it, on nothing but the page. A faint fill comes under the pointer. */
function AppTile({ application, next }: { application: PortalApplication; next: boolean }) {
  const name = useRef<HTMLSpanElement>(null)
  const [tip, setTip] = useState<string[] | null>(null)

  // The tooltip has only what the tile does not show: the rest of a cut-off name, and the description.
  function hint(open: boolean) {
    const cut = name.current && name.current.scrollHeight > name.current.clientHeight
    const lines = [cut ? application.name : '', application.description?.trim() ?? ''].filter(Boolean)
    setTip(open && lines.length ? lines : null)
  }

  const label = (
    <span ref={name} className="line-clamp-2 w-full text-[13px] leading-[1.4] font-medium sm:text-sm sm:leading-[1.4]">
      {application.name}
    </span>
  )
  if (!application.launchUrl) {
    return (
      <div className={`${TILE} text-ink-3`}>
        <span className="opacity-50">
          <AppIcon application={application} />
        </span>
        <span className="flex w-full flex-col gap-0.5">
          {label}
          <span className="text-xs">연결 주소가 없어요</span>
        </span>
      </div>
    )
  }
  return (
    <Tooltip open={tip !== null} onOpenChange={hint} delayDuration={500}>
      <TooltipTrigger asChild>
        <a
          href={application.launchUrl}
          target="_blank"
          rel="noopener noreferrer"
          data-next={next || undefined}
          className={`${TILE} text-ink transition-[background-color] duration-(--dur-fast) ease-noon hover:bg-surface-2 focus-visible:-outline-offset-2 active:bg-surface-3 group-has-[[role=search]_input:focus]/launcher:data-next:bg-surface-2`}
        >
          <AppIcon application={application} />
          {label}
        </a>
      </TooltipTrigger>
      <TooltipContent side="bottom" className="flex-col items-start gap-1">
        {tip?.map((line) => <span key={line}>{line}</span>)}
      </TooltipContent>
    </Tooltip>
  )
}

function AppGrid({ items, next, label }: { items: PortalApplication[]; next?: PortalApplication; label?: string }) {
  return (
    <ul className={GRID} aria-label={label}>
      {items.map((application) => (
        <li key={application.slug} className="min-w-0">
          <AppTile application={application} next={application === next} />
        </li>
      ))}
    </ul>
  )
}

function LoadingGrid() {
  return (
    <div className={GRID} role="status" aria-label="앱을 불러오는 중">
      {Array.from({ length: 6 }, (_, index) => (
        <div key={index} className={TILE}>
          <Skeleton className="size-14 rounded-lg" />
          <Skeleton className="my-[3px] h-3 w-20 max-w-full sm:my-1" />
        </div>
      ))}
    </div>
  )
}

export function PortalHomePage() {
  const { data: session } = useQuery(sessionQuery)
  const { data: applications, isPending, refetch, isFetching } = useQuery(applicationsQuery)
  const [requesting, setRequesting] = useState(false)
  const [query, setQuery] = useState('')
  const field = useRef<HTMLInputElement>(null)
  const firstName = session?.user.name?.split(' ')[0] ?? ''

  const searchable = (applications?.length ?? 0) >= SEARCH_FROM
  const searching = searchable && query.trim() !== ''
  const found = searching ? findApplications(applications ?? [], query) : []
  // What Enter opens. While the field has the focus, that tile is filled as if the pointer were on it.
  const next = found.find((application) => application.launchUrl)

  function openNext(event: FormEvent) {
    event.preventDefault()
    if (next?.launchUrl) window.open(next.launchUrl, '_blank', 'noopener,noreferrer')
  }

  function clear() {
    setQuery('')
    field.current?.focus()
  }

  const request = (
    <Button variant="outline" onClick={() => setRequesting(true)}>
      <HandHelpingIcon data-icon="inline-start" />
      앱 요청
    </Button>
  )
  const empty = applications?.length === 0

  return (
    <div className="group/launcher mx-auto flex w-full max-w-4xl flex-col gap-5 pt-5 sm:gap-6 sm:pt-10">
      {/* One row; on a phone the search takes the row under it. */}
      <header className="flex min-h-9 flex-wrap items-center gap-x-2 gap-y-4">
        <h1 className="min-w-0 flex-1 truncate text-xl leading-[1.3] font-semibold tracking-[-0.01em] text-ink">
          {firstName ? `${firstName}님, 안녕하세요` : '내 앱'}
        </h1>
        {searchable ? (
          <form role="search" onSubmit={openNext} className="order-last w-full sm:order-none sm:w-60">
            <InputGroup>
              <InputGroupAddon>
                <SearchIcon />
              </InputGroupAddon>
              <InputGroupInput
                ref={field}
                className="text-base sm:text-sm"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Escape' && !event.nativeEvent.isComposing) setQuery('')
                }}
                aria-label="앱 이름으로 찾기"
                placeholder="앱 이름으로 찾기"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="go"
              />
              {query ? (
                <InputGroupAddon align="inline-end">
                  <InputGroupButton size="icon-xs" aria-label="지우기" onClick={clear}>
                    <XIcon />
                  </InputGroupButton>
                </InputGroupAddon>
              ) : null}
            </InputGroup>
            <span className="sr-only" role="status">
              {searching ? (found.length ? `앱 ${found.length}개` : '맞는 앱이 없어요') : ''}
            </span>
          </form>
        ) : null}
        {empty ? null : request}
      </header>
      <RequestAppDialog open={requesting} onOpenChange={setRequesting} />

      {isPending ? (
        <LoadingGrid />
      ) : !applications ? (
        <Alert variant="destructive">
          <AlertDescription>앱 목록을 불러오지 못했어요.</AlertDescription>
          <AlertAction>
            <Button variant="outline" size="sm" disabled={isFetching} onClick={() => refetch()}>
              다시 시도
            </Button>
          </AlertAction>
        </Alert>
      ) : empty ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>아직 쓸 수 있는 앱이 없어요</EmptyTitle>
            <EmptyDescription>필요한 앱을 관리자에게 요청하세요.</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>{request}</EmptyContent>
        </Empty>
      ) : searching ? (
        found.length ? (
          <AppGrid items={found} next={next} label="찾은 앱" />
        ) : (
          <Empty>
            <EmptyHeader>
              <EmptyTitle className="break-all">‘{query.trim()}’에 맞는 앱이 없어요</EmptyTitle>
              <EmptyDescription>이름을 다시 확인하거나 관리자에게 앱을 요청하세요.</EmptyDescription>
            </EmptyHeader>
            <EmptyContent>
              <Button variant="outline" onClick={clear}>
                전체 앱 보기
              </Button>
            </EmptyContent>
          </Empty>
        )
      ) : (
        <div className="flex flex-col gap-8">
          {groupApplications(applications).map(({ heading, items }) => (
            <section key={heading ?? ''} className="flex flex-col gap-1">
              {heading ? <h2 className="text-[13px] font-medium text-ink-2">{heading}</h2> : null}
              <AppGrid items={items} label={heading ?? '앱'} />
            </section>
          ))}
        </div>
      )}
    </div>
  )
}
