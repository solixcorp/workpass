import { useQuery } from '@tanstack/react-query'
import { HandHelpingIcon, SearchIcon, XIcon } from 'lucide-react'
import { useRef, useState, type FormEvent } from 'react'
import { Alert, AlertAction, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { RequestAppDialog } from '@/features/me/request-app-dialog'
import { applicationsQuery, type PortalApplication } from '@/lib/queries'
import { TrustThisDevice } from './trust-device-dialog'
import { findApplications, groupApplications, monogram, SEARCH_FROM } from './launcher'

/** Three tiles on a phone, then as many 128px ones as fit (seven on a desktop). A tile's icon and name stand in its
    middle; the grid hangs outside the column, so on a desktop the first icon still starts under the category name. */
const GRID = '-mx-3 grid grid-cols-3 gap-y-2 sm:-mx-6 sm:grid-cols-[repeat(auto-fill,minmax(128px,1fr))] lg:-mx-[37px]'
const TILE = 'flex h-full min-w-0 flex-col items-center gap-2.5 rounded-lg p-3 text-center'
/** The category names, and the page title where there are none: the strongest text on the page. */
const HEADING = 'text-[22px] leading-[1.25] font-semibold tracking-[-0.02em] text-ink sm:text-display'
/** The tab that shows every category. No category has an empty name. */
const ALL = ''

function AppIcon({ application }: { application: PortalApplication }) {
  const [broken, setBroken] = useState(false)
  return (
    <span className="relative flex size-16 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-surface-2 text-2xl font-medium text-ink-2 after:absolute after:inset-0 after:rounded-[inherit] after:shadow-[inset_0_0_0_1px_var(--border)] has-[img]:bg-transparent">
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

/** The categories one under the other: a big name, close to its own apps and far from the ones before. */
function Chapters({ groups }: { groups: ReturnType<typeof groupApplications> }) {
  return (
    <div className="flex flex-col gap-10 sm:gap-12">
      {groups.map(({ heading, items }) => (
        <section key={heading ?? ''} className="flex flex-col gap-2 sm:gap-3">
          {heading ? <h2 className={`${HEADING} break-words`}>{heading}</h2> : null}
          <AppGrid items={items} label={heading ?? '앱'} />
        </section>
      ))}
    </div>
  )
}

function LoadingChapter() {
  return (
    <div className="flex flex-col gap-2 sm:gap-3" role="status" aria-label="앱을 불러오는 중">
      <Skeleton className="my-[3px] h-[22px] w-16 sm:h-[29px] sm:w-20" />
      <div className={GRID}>
        {Array.from({ length: 6 }, (_, index) => (
          <div key={index} className={TILE}>
            <Skeleton className="size-16 rounded-lg" />
            <Skeleton className="my-[3px] h-3 w-20 max-w-full sm:my-1" />
          </div>
        ))}
      </div>
    </div>
  )
}

export function PortalHomePage() {
  const { data: applications, isPending, refetch, isFetching } = useQuery(applicationsQuery)
  const [requesting, setRequesting] = useState(false)
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState(ALL)
  const field = useRef<HTMLInputElement>(null)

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
  const groups = groupApplications(applications ?? [])
  const switchable = searchable && groups.length > 1
  // A search goes through every category, and so does a category that is gone since it was chosen.
  const shown = switchable && !searching && groups.some(({ heading }) => heading === category) ? category : ALL

  const apps = searching ? (
    found.length ? (
      <AppGrid items={found} next={next} label="찾은 앱" />
    ) : (
      <Empty>
        <EmptyHeader>
          <EmptyTitle className="break-all">‘{query.trim()}’에 맞는 앱이 없어요</EmptyTitle>
          <EmptyDescription>이름을 다시 확인하거나 관리자에게 앱을 요청하세요.</EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button
            variant="outline"
            onClick={() => {
              setCategory(ALL)
              clear()
            }}
          >
            전체 앱 보기
          </Button>
        </EmptyContent>
      </Empty>
    )
  ) : (
    <Chapters groups={shown === ALL ? groups : groups.filter(({ heading }) => heading === shown)} />
  )

  return (
    <Tabs
      value={shown}
      onValueChange={(value) => {
        setCategory(value)
        setQuery('')
      }}
      className={`group/launcher @container mx-auto w-full max-w-4xl pt-3 sm:pt-10 ${isPending || groups.length > 1 ? 'gap-6 sm:gap-10' : 'gap-3 sm:gap-4'}`}
    >
      {/* Categories on the left, search on the right. On a narrow page the search has the row above to itself, so it
          comes first in the source. */}
      <header className={`flex min-h-9 flex-row-reverse flex-wrap items-center gap-x-4 ${isPending || switchable ? 'gap-y-4' : 'gap-y-6'}`}>
        <div className={`flex items-center gap-2 ${searchable || isPending ? 'w-full @3xl:w-auto' : ''}`}>
          {isPending ? <Skeleton className="h-9 min-w-0 flex-1 rounded-md @3xl:w-60 @3xl:flex-none" /> : null}
          {searchable ? (
            <form role="search" onSubmit={openNext} className="min-w-0 flex-1 @3xl:w-60 @3xl:flex-none">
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
        </div>
        {/* The title is seen only where no categories stand in its place, and stays quiet above category names. */}
        <h1 className={isPending || switchable ? 'sr-only' : `mr-auto ${groups.length > 1 ? 'text-md font-medium text-ink-2' : HEADING}`}>내 앱</h1>
        {isPending ? <Skeleton className="mr-auto h-9 w-72 max-w-full rounded-full" /> : null}
        {switchable ? (
          <TabsList aria-label="카테고리" className="mr-auto">
            {[ALL, ...groups.map(({ heading }) => heading ?? '')].map((name) => (
              <TabsTrigger key={name} value={name}>
                <span className="max-w-40 truncate">{name || '전체'}</span>
              </TabsTrigger>
            ))}
          </TabsList>
        ) : null}
      </header>
      <RequestAppDialog open={requesting} onOpenChange={setRequesting} />
      <TrustThisDevice />

      {isPending ? (
        <LoadingChapter />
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
      ) : switchable ? (
        // The links inside take the focus themselves, so the panel is no stop of its own.
        <TabsContent key={shown} value={shown} tabIndex={-1}>
          {apps}
        </TabsContent>
      ) : (
        apps
      )}
    </Tabs>
  )
}
