import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, Outlet, useNavigate, useRouterState } from '@tanstack/react-router'
import { useEffect, useRef } from 'react'
import { SegmentedControl } from 'noon-ui'
import { toast } from 'sonner'
import { setTheme, useThemeChoice, type ThemeChoice } from '@/lib/theme'
import {
  AppWindowIcon,
  BlocksIcon,
  Building2Icon,
  BuildingIcon,
  ChevronsUpDownIcon,
  HandHelpingIcon,
  UserRoundIcon,
  InboxIcon,
  LayoutDashboardIcon,
  PlugZapIcon,
  LogOutIcon,
  MapPinIcon,
  MonitorIcon,
  MoonIcon,
  ScaleIcon,
  ScrollTextIcon,
  SendIcon,
  SettingsIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SunIcon,
  UsersRoundIcon,
} from 'lucide-react'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
  useSidebar,
} from '@/components/ui/sidebar'
import { canOpenAdminConsole, canViewAdminNavPath } from '@/lib/admin-roles'
import { ProgressiveProfileBannerOrDialog } from '@/features/me/progressive-profile-dialog'
import { apiFetch } from '@/lib/api'
import { accountsQuery, membershipsQuery } from '@/lib/accounts'
import { pendingCertificationsQuery } from '@/lib/certifications'
import { myProfileQuery } from '@/lib/me'
import { picturePath } from '@/lib/picture'
import { sessionQuery } from '@/lib/queries'
import { signOutEverywhere, signOutSteps } from '@/lib/sign-out'
import { BrandMark } from '@/components/brand-mark'
import { NotificationBell } from '@/components/notification-bell'
import { TopBarTitle } from '@/components/top-bar-title'
import { ListGestures } from '@/components/list-gestures'
import { SelectionKeys } from '@/components/selection-bar'
import { WaitingRequest } from '@/features/approvals/waiting-request'
import { AdminReauth } from '@/features/auth/admin-reauth'
import { StepUpBanner } from '@/features/auth/step-up-banner'
import { PairingWaiting } from '@/features/security/pairing/pairing-waiting'
import { InstallBanner } from '@/features/install/install-banner'

/** `also` is a page reached from this one, under which it stays marked. */
type NavItem = { to: string; label: string; icon: typeof AppWindowIcon; exact?: boolean; also?: string }
/** What waits on a page, beside its name in the sidebar: a muted number, amber when it needs someone soon. */
type NavCounts = Record<string, { count: number; tone?: 'warn' }>

const PORTAL_NAV: NavItem[] = [
  { to: '/', label: '내 앱', icon: AppWindowIcon, exact: true },
  { to: '/requests', label: '접근 요청', icon: HandHelpingIcon },
  { to: '/accounts', label: '내 조직', icon: BuildingIcon },
  { to: '/me', label: '내 정보', icon: UserRoundIcon },
  { to: '/security', label: '보안', icon: ShieldCheckIcon, also: '/activity' },
]

/** The console's pages, grouped by what they are about; a group with nothing this role may open is left out. */
const ADMIN_NAV_GROUPS: Array<{ label?: string; items: NavItem[] }> = [
  { items: [{ to: '/admin', label: '개요', icon: LayoutDashboardIcon, exact: true }] },
  {
    label: '사람',
    items: [
      { to: '/admin/users', label: '사용자', icon: UserRoundIcon },
      { to: '/admin/groups', label: '그룹', icon: UsersRoundIcon },
      { to: '/admin/accounts', label: '조직', icon: Building2Icon },
    ],
  },
  {
    label: '앱과 접근',
    items: [
      { to: '/admin/applications', label: '앱', icon: BlocksIcon },
      { to: '/admin/access-requests', label: '접근 요청 관리', icon: InboxIcon },
    ],
  },
  {
    label: '보안',
    items: [
      { to: '/admin/audit', label: '감사 로그', icon: ScrollTextIcon },
      { to: '/admin/reports', label: '의심 활동 신고', icon: ShieldAlertIcon },
      { to: '/admin/policies', label: '정책', icon: ScaleIcon },
      { to: '/admin/locations', label: '로그인 위치', icon: MapPinIcon },
    ],
  },
  {
    label: '시스템',
    items: [
      { to: '/admin/delivery', label: '메시지 발송', icon: SendIcon },
      { to: '/admin/integrations', label: '연동', icon: PlugZapIcon },
      { to: '/admin/settings', label: '설정', icon: SettingsIcon },
    ],
  },
]
const ADMIN_NAV = ADMIN_NAV_GROUPS.flatMap((group) => group.items)

/** The page's own name for the browser tab and for screen readers announcing a route change. */
function pageTitle(pathname: string): string {
  const adminItem = [...ADMIN_NAV].sort((a, b) => b.to.length - a.to.length).find((item) => (item.exact ? pathname === item.to : pathname.startsWith(item.to)) && pathname.startsWith('/admin'))
  if (adminItem) return adminItem.label.endsWith('관리') ? adminItem.label : `${adminItem.label} · 관리`
  if (pathname === '/activity') return '최근 보안 활동'
  if (pathname === '/me/details') return '추가 정보'
  const portalItem = [...PORTAL_NAV].sort((a, b) => b.to.length - a.to.length).find((item) => (item.exact ? pathname === item.to : pathname.startsWith(item.to)))
  return portalItem?.label ?? ''
}

function initials(name: string | undefined, email: string | undefined): string {
  const source = (name || email || '?').trim()
  return source.slice(0, 2).toUpperCase()
}

/**
 * The portal and the console are two places with a menu each, so neither has to be read through to find the
 * other. This moves between them; the dot says that something waits on the side not shown. Folded to its icons,
 * the sidebar has room for one button: the way to the other side.
 */
function PlaceSwitch({ console: inConsole, waiting }: { console: boolean; waiting: boolean }) {
  const { state, isMobile } = useSidebar()
  if (state === 'collapsed' && !isMobile) {
    const [to, label, Icon] = inConsole ? (['/', '포털로 이동', AppWindowIcon] as const) : (['/admin', '관리로 이동', LayoutDashboardIcon] as const)
    return (
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarMenuButton asChild tooltip={label} variant="outline">
            <Link to={to} aria-label={label}>
              <Icon />
            </Link>
          </SidebarMenuButton>
        </SidebarMenuItem>
      </SidebarMenu>
    )
  }
  return (
    <SegmentedControl full role="navigation" aria-label="포털과 관리" className="shrink-0 max-md:h-10">
      {([['/', '포털', !inConsole], ['/admin', '관리', inConsole]] as const).map(([to, label, active]) => (
        <Link
          key={to}
          to={to}
          data-active={active}
          aria-current={active ? 'true' : undefined}
          className="relative z-1 inline-flex h-full items-center justify-center gap-1.5 rounded-full text-[13px] font-medium text-ink-2 outline-none transition-colors duration-(--dur) hover:text-ink focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-(--ring-color) data-[active=true]:text-ink"
        >
          {label}
          {waiting && !active ? (
            <>
              <span aria-hidden className="size-1.5 rounded-full bg-warn" />
              <span className="sr-only">확인할 일 있음</span>
            </>
          ) : null}
        </Link>
      ))}
    </SegmentedControl>
  )
}

function NavGroup({ label, items, counts }: { label?: string; items: NavItem[]; counts?: NavCounts }) {
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  // On a phone the sidebar covers the page, so it gets out of the way once a page is chosen.
  const { setOpenMobile } = useSidebar()
  return (
    <SidebarGroup className="py-0">
      {label ? <SidebarGroupLabel className="md:[@media(max-height:740px)]:h-6">{label}</SidebarGroupLabel> : null}
      <SidebarGroupContent>
        <SidebarMenu>
          {items.map((item) => {
            const active = item.exact ? pathname === item.to : pathname.startsWith(item.to) || pathname === item.also
            const waiting = counts?.[item.to]
            return (
              <SidebarMenuItem key={item.to}>
                <SidebarMenuButton asChild isActive={active} className="h-10 md:h-9 md:[@media(max-height:740px)]:h-8" tooltip={waiting ? `${item.label} ${waiting.count}` : item.label}>
                  <Link to={item.to} onClick={() => setOpenMobile(false)}>
                    <item.icon />
                    <span>{item.label}</span>
                  </Link>
                </SidebarMenuButton>
                {waiting ? (
                  <SidebarMenuBadge data-tone={waiting.tone} className="text-[13px] md:top-2! md:[@media(max-height:740px)]:top-1.5! data-[tone=warn]:font-medium data-[tone=warn]:text-warn-text" aria-label={`${waiting.count}건 대기`}>
                    {waiting.count > 99 ? '99+' : waiting.count}
                  </SidebarMenuBadge>
                ) : null}
              </SidebarMenuItem>
            )
          })}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}

export function AppShell() {
  const { data: session } = useQuery(sessionQuery)
  const { data: profile } = useQuery(myProfileQuery)
  // Only a place an administrator registered has a name; anywhere else shows nothing.
  const place = useQuery({
    queryKey: ['me', 'place'],
    queryFn: async () => (await apiFetch<{ place: string | null }>('/api/me/place')).place,
    enabled: Boolean(session),
    staleTime: 60_000,
  }).data
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const admin = canOpenAdminConsole(session)
  const user = session?.user
  const themeChoice = useThemeChoice()
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  // Counts beside the sidebar's pages, as in Obelisk: requests waiting on me, and the overview's to-dos.
  const reviews = useQuery({
    queryKey: ['access', 'reviews'],
    queryFn: async () => (await apiFetch<{ pending: unknown[] }>('/api/access-requests/reviews')).pending,
    enabled: Boolean(session),
    staleTime: 30_000,
  })
  const overview = useQuery({
    queryKey: ['admin', 'overview'],
    queryFn: () => apiFetch<{ tasks: Array<{ count: number; to: string; severity: 'high' | 'normal' }> }>('/api/admin/overview'),
    enabled: canViewAdminNavPath(session, '/admin'),
    staleTime: 30_000,
  })
  // With one company there is nothing to choose or manage: the pages of organizations come up once there are some.
  // Until then the settings page leads to them, and an invitation to its own address.
  const memberships = useQuery({ ...membershipsQuery, enabled: Boolean(session), staleTime: 30_000 })
  const organizations = useQuery({ ...accountsQuery, enabled: canViewAdminNavPath(session, '/admin/accounts') })
  const portalNav = (memberships.data?.accounts.length ?? 0) > 1 ? PORTAL_NAV : PORTAL_NAV.filter((item) => item.to !== '/accounts')
  const adminNav = ADMIN_NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => canViewAdminNavPath(session, item.to) && (item.to !== '/admin/accounts' || organizations.data?.accounts.length || organizations.isError)),
  })).filter((group) => group.items.length)
  // Access reviews and staged approvals wait on the same page.
  const inbox = useQuery({ ...pendingCertificationsQuery, enabled: Boolean(session) })
  const waiting = (reviews.data?.length ?? 0) + (inbox.data ?? 0)
  const portalCounts: NavCounts = waiting ? { '/requests': { count: waiting } } : {}
  const adminCounts: NavCounts = {}
  for (const task of overview.data?.tasks ?? []) {
    // Only what waits on a decision; a count beside 사용자 would read as the number of users.
    if (!task.count || (task.to !== '/admin/access-requests' && task.to !== '/admin/reports')) continue
    const previous = adminCounts[task.to]
    adminCounts[task.to] = { count: (previous?.count ?? 0) + task.count, tone: task.severity === 'high' || previous?.tone ? 'warn' : undefined }
  }
  useEffect(() => {
    const title = pageTitle(pathname)
    document.title = title ? `${title} · WorkPass` : 'WorkPass'
  }, [pathname])

  const inConsole = admin && /^\/admin(\/|$)/.test(pathname)
  const waitsElsewhere = Object.keys(inConsole ? portalCounts : adminCounts).length > 0

  const topBar = useRef<HTMLElement>(null)
  const pageContent = useRef<HTMLDivElement>(null)
  const leaving = useRef(false)
  async function signOut() {
    if (leaving.current) return
    leaving.current = true
    // Usually too quick to need a word; the apps that are told as well can take a moment.
    const slow = setTimeout(() => toast('로그아웃하고 있어요.', { id: 'sign-out', duration: Infinity }), 800)
    try {
      await signOutEverywhere(signOutSteps(queryClient))
    } catch {
      toast.error('로그아웃하지 못했어요. 연결을 확인하고 다시 시도하세요.', { id: 'sign-out', duration: 6000 })
      return
    } finally {
      clearTimeout(slow)
      leaving.current = false
    }
    toast.dismiss('sign-out')
    queryClient.clear()
    await navigate({ to: '/login', replace: true })
  }

  return (
    <SidebarProvider>
      <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-[100] focus:rounded-md focus:border focus:bg-surface focus:px-3 focus:py-2 focus:text-sm focus:shadow-(--shadow-md)">
        본문으로 건너뛰기
      </a>
      <Sidebar collapsible="icon">
        <SidebarHeader className="h-[52px] justify-center py-0">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton asChild tooltip="WorkPass" className="h-10 gap-2.5">
                <Link to="/">
                  <BrandMark className="text-ink! size-[17px]! group-data-[collapsible=icon]:size-4!" />
                  <span className="text-[15px] font-semibold tracking-[-0.01em]">WorkPass</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>
        {admin ? (
          <div className="px-2 pt-1 pb-3">
            <PlaceSwitch console={inConsole} waiting={waitsElsewhere} />
          </div>
        ) : null}
        <SidebarContent className="gap-3 pb-3 md:[@media(max-height:740px)]:gap-1.5">
          {inConsole
            ? adminNav.map((group) => <NavGroup key={group.label ?? group.items[0]!.to} label={group.label} items={group.items} counts={adminCounts} />)
            : <NavGroup items={portalNav} counts={portalCounts} />}
        </SidebarContent>
        <SidebarFooter>
          <SidebarMenu>
            {place ? (
              <SidebarMenuItem>
                <p title={`${place}에서 접속 중`} className="flex h-9 min-w-0 items-center gap-2 px-2 text-sm text-ink-2 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0">
                  <MapPinIcon aria-hidden="true" className="size-4 shrink-0 text-ink-3" />
                  <span className="flex min-w-0 group-data-[collapsible=icon]:sr-only">
                    <span className="truncate">{place}</span>
                    <span className="shrink-0">에서 접속 중</span>
                  </span>
                </p>
              </SidebarMenuItem>
            ) : null}
            <SidebarMenuItem>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <SidebarMenuButton size="lg" className="gap-2.5 px-2 group-data-[collapsible=icon]:p-1.5!">
                    <Avatar size="sm">
                      <AvatarImage src={picturePath(profile?.picture) ?? undefined} alt="" />
                      <AvatarFallback className="text-[10px]">{initials(user?.name, user?.email)}</AvatarFallback>
                    </Avatar>
                    <div className="flex min-w-0 flex-col gap-0.5 leading-tight">
                      <span className="truncate text-[15px]">{user?.name}</span>
                      <span className="truncate text-[13px] text-ink-3">{user?.email}</span>
                    </div>
                    <ChevronsUpDownIcon className="ml-auto size-4! text-ink-3!" />
                  </SidebarMenuButton>
                </DropdownMenuTrigger>
                <DropdownMenuContent side="top" align="start" className="w-(--radix-dropdown-menu-trigger-width) min-w-60">
                  <DropdownMenuLabel className="truncate">{user?.email}</DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  <DropdownMenuLabel>화면 모드</DropdownMenuLabel>
                  <DropdownMenuRadioGroup value={themeChoice} onValueChange={(value) => setTheme(value as ThemeChoice)}>
                    <DropdownMenuRadioItem value="light">
                      <SunIcon />
                      밝게
                    </DropdownMenuRadioItem>
                    <DropdownMenuRadioItem value="dark">
                      <MoonIcon />
                      어둡게
                    </DropdownMenuRadioItem>
                    <DropdownMenuRadioItem value="system">
                      <MonitorIcon />
                      기기 설정 따르기
                    </DropdownMenuRadioItem>
                  </DropdownMenuRadioGroup>
                  <DropdownMenuSeparator />
                  <DropdownMenuGroup>
                    <DropdownMenuItem onSelect={signOut}>
                      <LogOutIcon />
                      로그아웃
                    </DropdownMenuItem>
                  </DropdownMenuGroup>
                </DropdownMenuContent>
              </DropdownMenu>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarFooter>
      </Sidebar>
      <SidebarInset id="main-content" tabIndex={-1} className="min-w-0 outline-none">
        {/* Obelisk's top bar: 52px on the pure base, quiet icon buttons; a hairline fades in once the page scrolls under it. */}
        <header ref={topBar} className="app-topbar sticky top-0 z-20 flex h-[52px] shrink-0 items-center gap-2 bg-background pr-3 pl-2">
          <SidebarTrigger />
          <TopBarTitle content={pageContent} bar={topBar} />
          <div className="ml-auto flex items-center gap-1">
            <NotificationBell />
          </div>
        </header>
        <div ref={pageContent} className="flex min-w-0 flex-1 flex-col gap-6 px-4 pb-24 sm:px-6 lg:px-10">
          <AdminReauth />
          <StepUpBanner />
          <WaitingRequest />
          <PairingWaiting />
          <ProgressiveProfileBannerOrDialog />
          <InstallBanner />
          {/* Keyed by the path so each page fades and rises in on navigation, as in Obelisk. */}
          <div key={pathname} className="route-in flex min-w-0 flex-1 flex-col">
            <Outlet />
          </div>
        </div>
        <ListGestures />
        <SelectionKeys />
      </SidebarInset>
    </SidebarProvider>
  )
}
