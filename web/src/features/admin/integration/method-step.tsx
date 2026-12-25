import { Link } from '@tanstack/react-router'
import { AppWindowIcon, ArrowLeftRightIcon, BookmarkIcon, BuildingIcon, ChevronRightIcon, KeyRoundIcon, SmartphoneIcon, TerminalIcon, TextCursorInputIcon, type LucideIcon } from 'lucide-react'
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item'
import { approvalMethodStatus, isApprovalMethod, METHODS, type Discovery, type Method } from '@/lib/integrations'

const ICONS: Record<Method, LucideIcon> = {
  oidc: AppWindowIcon,
  saml: BuildingIcon,
  bookmark: BookmarkIcon,
  swa: TextCursorInputIcon,
  api: ArrowLeftRightIcon,
  wsfed: KeyRoundIcon,
  device_code: TerminalIcon,
  ciba: SmartphoneIcon,
}

/** The first step of adding an app: what is being connected. Each choice opens its form, so going back is the browser's own. */
export function MethodStep({ discovery, failed }: { discovery?: Discovery; failed: boolean }) {
  return (
    <div className="flex flex-col gap-6">
      {[
        { title: '많이 쓰는 방법', methods: METHODS.filter((method) => method.common) },
        { title: '다른 기기에서 승인', methods: METHODS.filter((method) => isApprovalMethod(method.value)) },
        { title: '그 밖의 방법', methods: METHODS.filter((method) => !method.common && !isApprovalMethod(method.value)) },
      ].map((group) => (
        <section key={group.title} className="flex flex-col gap-2.5">
          <h2 className="text-[13px] font-medium text-ink-2">{group.title}</h2>
          <ul className={group.methods.length === 2 ? 'grid gap-2.5 md:grid-cols-2' : 'grid gap-2.5 md:grid-cols-3'}>
            {group.methods.map(({ value, title, protocol, description }) => {
              const Icon = ICONS[value]
              const unavailable = isApprovalMethod(value) ? approvalMethodStatus(value, discovery, failed) : null
              const content = (
                <>
                  <ItemMedia variant="icon"><Icon /></ItemMedia>
                  <ItemContent className="gap-0.5">
                    <ItemTitle className="flex-wrap gap-x-1.5 gap-y-0">
                      {title}
                      <span className="text-xs font-normal text-ink-3">{protocol}</span>
                    </ItemTitle>
                    <ItemDescription className="line-clamp-none text-[13px]">{description}</ItemDescription>
                    {unavailable ? <p className="mt-1 text-xs text-ink-2">{unavailable}</p> : null}
                  </ItemContent>
                  {unavailable ? null : (
                    <ItemActions className="text-ink-3 md:hidden"><ChevronRightIcon className="size-4" /></ItemActions>
                  )}
                </>
              )
              return (
                <li key={value} className="flex">
                  {unavailable ? (
                    <Item variant="outline" size="sm" aria-disabled className="w-full flex-nowrap bg-tint text-ink-2 md:items-start">{content}</Item>
                  ) : (
                    <Item variant="outline" size="sm" className="w-full flex-nowrap md:items-start" asChild>
                      <Link to="/admin/applications/new" search={{ method: value }}>{content}</Link>
                    </Item>
                  )}
                </li>
              )
            })}
          </ul>
        </section>
      ))}
    </div>
  )
}
