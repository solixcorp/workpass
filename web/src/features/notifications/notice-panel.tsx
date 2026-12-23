import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { ChevronDownIcon } from 'lucide-react'
import { cn } from 'cn'
import { useId, useMemo, useState, type ReactNode } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { notificationsQuery, readNotifications } from '@/lib/me'
import { groupNotices, panelSections, type NoticeEntry } from './notice'
import { AppMark, NoticeMark, NoticeSkeletons, NoticeTime, UnreadDot } from './notice-row'
import { DETAIL, titleClass, useAppsByName, useNow, type AppsByName } from './notice-shared'

const ROW =
  'flex w-full gap-3 rounded-md px-3 py-2.5 text-left transition-colors duration-(--dur-fast) ease-noon hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color) active:bg-surface-3'

/** A button that goes away once pressed hands the keyboard focus to the panel, so Tab goes on from there. */
function keepFocus(button: HTMLElement) {
  button.closest<HTMLElement>('[role="dialog"]')?.focus()
}

/** The newest notifications under the bell: warnings first, then by day, new apps of one time as one entry. */
export function NoticePanel({ title, onClose, onSettings }: { title: ReactNode; onClose: () => void; onSettings: () => void }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { data, isPending, isFetching, refetch } = useQuery(notificationsQuery)
  const apps = useAppsByName()
  const now = useNow()
  const heading = useId()
  const sections = useMemo(() => panelSections(groupNotices(data?.notifications ?? []), now), [data, now])

  const read = useMutation({
    mutationFn: (ids?: string[]) => readNotifications(ids),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: notificationsQuery.queryKey }),
    onError: () => toast.error('읽음으로 표시하지 못했어요.'),
  })
  const markRead = (entry: NoticeEntry) => {
    if (entry.unread.length) read.mutate(entry.unread)
  }

  function follow(entry: NoticeEntry) {
    markRead(entry)
    if (!entry.link) return
    onClose()
    void navigate({ to: entry.link })
  }

  return (
    <>
      <div className="flex min-h-[52px] shrink-0 items-center gap-2 pr-2 pl-5 max-md:min-h-[62px] max-md:pr-14">
        {title}
        {data?.unread ? (
          <Button variant="ghost" size="sm" className="ml-auto text-ink-2" disabled={read.isPending} onClick={(event) => {
            keepFocus(event.currentTarget)
            read.mutate(undefined)
          }}>
            모두 읽음
          </Button>
        ) : null}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-2 pb-2">
        {isPending ? (
          <NoticeSkeletons count={5} className="px-3" />
        ) : !data ? (
          <Empty className="py-14">
            <EmptyHeader>
              <EmptyTitle>알림을 불러오지 못했어요</EmptyTitle>
            </EmptyHeader>
            <EmptyContent>
              <Button variant="outline" size="sm" disabled={isFetching} onClick={(event) => {
                keepFocus(event.currentTarget)
                void refetch()
              }}>
                다시 시도
              </Button>
            </EmptyContent>
          </Empty>
        ) : sections.length === 0 ? (
          <Empty className="py-14">
            <EmptyHeader>
              <EmptyTitle>아직 알림이 없어요</EmptyTitle>
              <EmptyDescription>새 앱, 접근 요청, 보안 소식을 여기서 알려 드려요.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          sections.map((section) => (
            <section key={section.id} aria-labelledby={`${heading}-${section.id}`} className="not-first:mt-3">
              <h3 id={`${heading}-${section.id}`} className="px-3 pt-1 pb-1 text-xs leading-5 font-medium text-ink-3">
                {section.label}
              </h3>
              <ul>
                {section.entries.map((entry) => (
                  <li key={entry.id}>
                    {entry.apps ? (
                      <AppsEntry entry={entry} names={entry.apps} apps={apps} now={now} onRead={() => markRead(entry)} onHome={() => follow(entry)} />
                    ) : (
                      <Entry entry={entry} apps={apps} now={now} dated={section.id !== 'attention'} onRead={() => markRead(entry)} onFollow={() => follow(entry)} />
                    )}
                  </li>
                ))}
              </ul>
            </section>
          ))
        )}
      </div>

      <div className="flex shrink-0 items-center justify-between border-t px-2 py-2">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            onClose()
            void navigate({ to: '/notifications' })
          }}
        >
          모두 보기
        </Button>
        <Button variant="ghost" size="sm" className="text-ink-2" onClick={onSettings}>
          알림 설정
        </Button>
      </div>
    </>
  )
}

function Entry({ entry, apps, now, dated, onRead, onFollow }: { entry: NoticeEntry; apps: AppsByName; now: number; dated: boolean; onRead: () => void; onFollow: () => void }) {
  const unread = entry.unread.length > 0
  const body = (
    <>
      <NoticeMark mark={entry.mark} app={entry.app} warn={entry.attention && unread} apps={apps} />
      <span className="flex min-w-0 flex-1 flex-col justify-center gap-0.5">
        <span className="flex gap-2">
          <span className={cn('min-w-0 flex-1', titleClass(unread))}>{entry.title}</span>
          <NoticeTime at={entry.createdAt} now={now} underHeading={dated} />
          <UnreadDot unread={unread} />
        </span>
        {entry.detail ? <span className={cn('line-clamp-2 pr-3.5', DETAIL)}>{entry.detail}</span> : null}
      </span>
    </>
  )
  // A new app opens right away, as from the launcher; one that is gone from there leads to 내 앱.
  const launchUrl = entry.mark === 'app' && entry.app ? apps.get(entry.app)?.launchUrl : null
  if (launchUrl) {
    return (
      <a href={launchUrl} target="_blank" rel="noopener noreferrer" className={ROW} onClick={onRead}>
        {body}
      </a>
    )
  }
  return (
    <button type="button" className={ROW} onClick={onFollow}>
      {body}
    </button>
  )
}

/** Several new apps: a few of them in the entry, all of them, ready to open, once it is unfolded. */
function AppsEntry({ entry, names, apps, now, onRead, onHome }: { entry: NoticeEntry; names: string[]; apps: AppsByName; now: number; onRead: () => void; onHome: () => void }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const unread = entry.unread.length > 0
  const shown = names.slice(0, 3)
  return (
    <>
      <button
        type="button"
        className={ROW}
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => {
          setOpen(!open)
          onRead()
        }}
      >
        <span className="grid size-9 shrink-0 grid-cols-2 content-center justify-center gap-0.5">
          {names.slice(0, 4).map((name) => (
            <AppMark key={name} name={name} apps={apps} className="size-[17px] rounded-[5px] text-[9px]" />
          ))}
        </span>
        <span className="flex min-w-0 flex-1 flex-col justify-center gap-0.5">
          <span className="flex gap-2">
            <span className={cn('min-w-0 flex-1', titleClass(unread))}>{entry.title}</span>
            <NoticeTime at={entry.createdAt} now={now} underHeading />
            <UnreadDot unread={unread} />
          </span>
          <span className={cn('flex items-center gap-1 pr-3.5', DETAIL)}>
            <span className="truncate">{shown.join(', ')}</span>
            {names.length > shown.length ? <span className="shrink-0">외 {names.length - shown.length}개</span> : null}
            <ChevronDownIcon aria-hidden="true" className={cn('ml-auto size-4 shrink-0 transition-transform duration-(--dur) ease-noon', open && 'rotate-180')} />
          </span>
        </span>
      </button>
      {open ? (
        <ul id={id} aria-label="새로 쓸 수 있는 앱" className="grid grid-cols-4 gap-y-1 px-1 pt-1 pb-2 animate-in duration-(--dur) ease-noon-out fade-in-0">
          {names.map((name) => (
            <li key={name} className="min-w-0">
              <AppTile name={name} apps={apps} onHome={onHome} />
            </li>
          ))}
        </ul>
      ) : null}
    </>
  )
}

const TILE =
  'flex h-full w-full flex-col items-center gap-1.5 rounded-md px-1 py-2 text-center transition-colors duration-(--dur-fast) ease-noon hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color) active:bg-surface-3'

function AppTile({ name, apps, onHome }: { name: string; apps: AppsByName; onHome: () => void }) {
  const launchUrl = apps.get(name)?.launchUrl
  const body = (
    <>
      <AppMark name={name} apps={apps} className="size-10" />
      <span className="line-clamp-2 w-full text-xs leading-[1.35] break-words text-ink">{name}</span>
    </>
  )
  return launchUrl ? (
    <a href={launchUrl} target="_blank" rel="noopener noreferrer" className={TILE}>
      {body}
    </a>
  ) : (
    <button type="button" className={TILE} onClick={onHome}>
      {body}
    </button>
  )
}
