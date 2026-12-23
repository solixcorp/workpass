import { Link } from '@tanstack/react-router'
import { AppWindowIcon, ArrowLeftRightIcon, BookmarkIcon, BuildingIcon, ChevronRightIcon, KeyRoundIcon, TextCursorInputIcon, type LucideIcon } from 'lucide-react'
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item'
import { METHODS, type Method } from '@/lib/integrations'

const ICONS: Record<Method, LucideIcon> = {
  oidc: AppWindowIcon,
  saml: BuildingIcon,
  bookmark: BookmarkIcon,
  swa: TextCursorInputIcon,
  api: ArrowLeftRightIcon,
  wsfed: KeyRoundIcon,
}

/** The first step of adding an app: what is being connected. Each choice opens its form, so going back is the browser's own. */
export function MethodStep() {
  return (
    <div className="flex flex-col gap-6">
      {[
        { title: '많이 쓰는 방법', methods: METHODS.filter((method) => method.common) },
        { title: '그 밖의 방법', methods: METHODS.filter((method) => !method.common) },
      ].map((group) => (
        <section key={group.title} className="flex flex-col gap-2.5">
          <h2 className="text-[13px] font-medium text-ink-2">{group.title}</h2>
          <ul className="grid gap-2.5 md:grid-cols-3">
            {group.methods.map(({ value, title, protocol, description }) => {
              const Icon = ICONS[value]
              return (
                <li key={value} className="flex">
                  <Item variant="outline" size="sm" className="flex-nowrap md:items-start" asChild>
                    <Link to="/admin/applications/new" search={{ method: value }}>
                      <ItemMedia variant="icon">
                        <Icon />
                      </ItemMedia>
                      <ItemContent className="gap-0.5">
                        <ItemTitle className="flex-wrap gap-x-1.5 gap-y-0">
                          {title}
                          <span className="text-xs font-normal text-ink-3">{protocol}</span>
                        </ItemTitle>
                        <ItemDescription className="line-clamp-none text-[13px]">{description}</ItemDescription>
                      </ItemContent>
                      <ItemActions className="text-ink-3 md:hidden">
                        <ChevronRightIcon className="size-4" />
                      </ItemActions>
                    </Link>
                  </Item>
                </li>
              )
            })}
          </ul>
        </section>
      ))}
    </div>
  )
}
