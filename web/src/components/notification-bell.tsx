import { useQuery } from '@tanstack/react-query'
import { BellIcon } from 'lucide-react'
import { cn } from 'cn'
import { Popover } from 'radix-ui'
import { useState, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from '@/components/ui/sheet'
import { POPOVER_SURFACE } from '@/components/ui/surfaces'
import { NoticePanel } from '@/features/notifications/notice-panel'
import { NotificationSettings } from '@/features/notifications/notification-settings'
import { useIsMobile } from '@/hooks/use-mobile'
import { notificationsQuery } from '@/lib/me'

const TITLE = 'text-md font-semibold tracking-[-0.01em] text-ink'

/** Opening moves the focus to the panel itself, so a second Enter does not press its first button. */
function focusPanel(event: Event) {
  event.preventDefault()
  if (event.currentTarget instanceof HTMLElement) event.currentTarget.focus()
}

/** The bell in the header: how many are unread, and the newest ones in a popover under it (a sheet on phones). */
export function NotificationBell() {
  const [open, setOpen] = useState(false)
  const [settings, setSettings] = useState(false)
  const isMobile = useIsMobile()
  const { data } = useQuery(notificationsQuery)
  const unread = data?.unread ?? 0

  const bell = (
    <Button variant="ghost" size="icon" className="relative data-[state=open]:bg-surface-2" aria-label={unread ? `알림, 읽지 않음 ${unread}개` : '알림'}>
      <BellIcon />
      {unread > 0 ? (
        <span className="absolute top-[3px] left-[18px] flex h-4 min-w-4 items-center justify-center rounded-full bg-danger-solid px-1 text-[10px] leading-none font-semibold text-white tabular-nums ring-2 ring-background">
          {unread > 9 ? '9+' : unread}
        </span>
      ) : null}
    </Button>
  )
  const panel = (title: ReactNode) => (
    <NoticePanel
      title={title}
      onClose={() => setOpen(false)}
      onSettings={() => {
        setOpen(false)
        setSettings(true)
      }}
    />
  )

  return (
    <>
      {isMobile ? (
        <Sheet open={open} onOpenChange={setOpen}>
          <SheetTrigger asChild>{bell}</SheetTrigger>
          <SheetContent side="bottom" aria-describedby={undefined} className="gap-0" onOpenAutoFocus={focusPanel}>
            {panel(<SheetTitle>알림</SheetTitle>)}
          </SheetContent>
        </Sheet>
      ) : (
        <Popover.Root open={open} onOpenChange={setOpen}>
          <Popover.Trigger asChild>{bell}</Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              align="end"
              sideOffset={6}
              collisionPadding={12}
              aria-labelledby="notification-panel-title"
              onOpenAutoFocus={focusPanel}
              className={cn(POPOVER_SURFACE, 'flex max-h-[min(640px,var(--radix-popover-content-available-height))] w-[400px] flex-col overflow-hidden p-0')}
            >
              {panel(
                <h2 id="notification-panel-title" className={TITLE}>
                  알림
                </h2>,
              )}
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>
      )}
      <NotificationSettings open={settings} onOpenChange={setSettings} />
    </>
  )
}
