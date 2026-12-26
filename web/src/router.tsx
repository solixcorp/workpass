import { QueryClient } from '@tanstack/react-query'
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  Outlet,
  redirect,
} from '@tanstack/react-router'
import { AppShell } from '@/components/app-shell'
import { onSessionEnded } from '@/lib/api'
import { signInRefused, type LoginRedirectError } from '@/lib/federation'
import { enrollmentQuery } from '@/lib/mfa'
import { GroupsPage } from '@/features/admin/groups-page'
import { LoadingScreen } from '@/components/loading-screen'
import { RouteError } from '@/components/route-error'
import { AccessRequestsAdminPage } from '@/features/admin/access-requests-page'
import { AccountsAdminPage } from '@/features/admin/accounts-admin-page'
import { AccountsPage } from '@/features/accounts/accounts-page'
import { ApplicationsPage } from '@/features/admin/applications-page'
import { ApplicationPage } from '@/features/admin/integration/application-page'
import { IntegrationWizardPage } from '@/features/admin/integration/integration-wizard-page'
import { cibaSearch } from '@/features/approvals/ciba'
import { ApprovalsPage, CibaPage } from '@/features/approvals/approvals-page'
import { waitsHere } from '@/features/approvals/waiting'
import { ConsentPage } from '@/features/approvals/consent-page'
import { DevicePage } from '@/features/approvals/device-page'
import { IntegrationsPage } from '@/features/integrations/integrations-page'
import { integrationSearch } from '@/features/integrations/sections'
import { DeliveryPage } from '@/features/delivery/delivery-page'
import { LocationPage } from '@/features/location/location-page'
import { LocationsPage } from '@/features/location/locations-page'
import { ReportsPage } from '@/features/admin/reports-page'
import { NotificationsPage } from '@/features/notifications/notifications-page'
import { ActivityPage } from '@/features/me/activity-page'
import { activitySearch } from '@/features/me/activity-period'
import { MyAccountPage } from '@/features/me/my-account-page'
import { MyDetailsPage } from '@/features/me/my-details-page'
import { UserDetailPage } from '@/features/admin/user-detail-page'
import { SignInPage } from '@/features/admin/user-detail/sign-in-page'
import { AddressPage } from '@/features/network/address-page'
import { NewIntegrationPage } from '@/features/admin/integration/new-integration-page'
import { AuditPage } from '@/features/admin/audit-page'
import { PoliciesPage } from '@/features/admin/policies-page'
import { SettingsPage } from '@/features/admin/settings/settings-page'
import { settingsSearch } from '@/lib/admin-settings'
import { AdminOverviewPage } from '@/features/admin/overview-page'
import { UsersPage } from '@/features/admin/users-page'
import { ActivationPage } from '@/features/auth/activation-page'
import { LoggedOutPage, LogoutConfirmPage } from '@/features/auth/logout-pages'
import { ShortSignOutPage } from '@/features/auth/short-sign-out-page'
import { SignOutPage } from '@/features/auth/sign-out-page'
import { ErrorPage } from '@/features/auth/error-page'
import { NotFoundInConsole, NotFoundPage } from '@/features/auth/not-found-page'
import { errorKind, type ErrorKind } from '@/lib/error-kind'
import { PHONE_PATH, PhonePage } from '@/features/install/phone-page'
import { LoginPage } from '@/features/auth/login-page'
import { VerifyDevicePage } from '@/features/auth/verify-device-page'
import { PortalHomePage } from '@/features/portal/home-page'
import { RequestsPage } from '@/features/requests/requests-page'
import { SecurityPage } from '@/features/security/security-page'
import { canOpenAdminConsole, canViewAdminNavPath } from '@/lib/admin-roles'
import { RegisterPage } from '@/features/auth/register-page'
import {
  AUTHORIZE_PATH,
  authorizeSearchFromSignedQuery,
  recallSignedQuery,
  rememberSignedQuery,
  resumableRequest,
} from '@/lib/authorize-url'
import { sessionQuery } from '@/lib/queries'
import { traceFrom } from '@/lib/trace'
import { keepInvite } from '@/lib/invite'
import { pairingApi } from '@/lib/pairing/api'
import { thisBrowser } from '@/lib/approval-place'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, refetchOnWindowFocus: false },
  },
})

type RouterContext = { queryClient: QueryClient }

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: Outlet,
})

function safeRedirect(value: unknown): string | undefined {
  // Only same-origin, in-app paths: never an absolute or protocol-relative URL.
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//')
    ? value
    : undefined
}

/**
 * Leave the SPA for the fixed WorkPass OAuth2 flow. A same-origin `href` redirect
 * would be treated as an in-app route, so this is a real document navigation;
 * the never-settling promise keeps the loading screen up until the browser leaves.
 */
function startWorkpassLogin(returnTo: string | undefined): Promise<never> {
  return leaveFor(workpassLoginUrl(returnTo))
}

function leaveFor(address: string): Promise<never> {
  window.location.replace(address)
  return new Promise<never>(() => undefined)
}

function workpassLoginUrl(returnTo: string | undefined): string {
  const target = new URL('/auth/login', window.location.origin)
  const safe = safeRedirect(returnTo)
  if (safe && safe !== '/') target.searchParams.set('redirect', safe)
  return target.toString()
}

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  validateSearch: (
    search: Record<string, unknown>,
  ): { redirect?: string; oq?: string; error?: LoginRedirectError } => {
    const target = safeRedirect(search.redirect)
    // `oq` is the signed OIDC request handed over by /sign-in; the backend
    // re-verifies its signature when it is resumed, so it is passed through.
    const oq = typeof search.oq === 'string' && search.oq.length <= 16384 ? search.oq : undefined
    return {
      ...(target ? { redirect: target } : {}),
      ...(oq ? { oq } : {}),
      ...(search.error === 'oauth' || search.error === 'denied' ? { error: search.error } : {}),
    }
  },
  beforeLoad: async ({ search }) => {
    // The sign-in screen only exists inside an authorization request. A bare
    // visit starts the fixed WorkPass OAuth2 flow, which comes back here
    // with the signed request attached.
    if (search.oq) return
    // Back from an outside service that did not let the person in: begin the same sign-in again, which says so.
    const again = search.error ? signInRefused(search.error) : null
    if (again) await leaveFor(again)
    await startWorkpassLogin(search.redirect)
  },
  pendingComponent: LoadingScreen,
  component: LoginPage,
})

const registerRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/register',
  component: RegisterPage,
})

const logoutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/logout',
  component: LogoutConfirmPage,
})

const loggedOutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/logged-out',
  validateSearch: (search: Record<string, unknown>): { error?: string; redirect?: string } => ({
    // The address parser turns a bare 1 into a number.
    ...(String(search.error) === '1' ? { error: '1' } : {}),
    ...(search.redirect === 'invalid' ? { redirect: 'invalid' } : {}),
  }),
  component: LoggedOutPage,
})

const errorRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/error',
  // Nothing from the address reaches the page as it is: the code picks one of four texts and the trace
  // code has to have its exact form. Everything else is dropped.
  validateSearch: (search: Record<string, unknown>): { code: ErrorKind; trace?: string } => {
    const trace = traceFrom(search.trace)
    return { code: errorKind(search.code), ...(trace ? { trace } : {}) }
  },
  component: ErrorPage,
})

const verifyDeviceRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/verify-device',
  validateSearch: (search: Record<string, unknown>): { next?: string; challenge?: string; opening?: string } => ({
    ...(typeof search.opening === 'string' && /^[0-9a-f-]{36}$/.test(search.opening) ? { opening: search.opening } : {}),
    ...(typeof search.next === 'string' && search.next.length <= 8192 ? { next: search.next } : {}),
    // The address parser turns a bare 1 into a number.
    ...(String(search.challenge) === '1' ? { challenge: '1' } : {}),
  }),
  component: VerifyDevicePage,
})

const consentRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/consent',
  component: ConsentPage,
})

const locationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/location',
  validateSearch: (search: Record<string, unknown>): { redirect?: string } =>
    typeof search.redirect === 'string' && search.redirect.length <= 8192 ? { redirect: search.redirect } : {},
  component: LocationPage,
})

/** The QR code on the computer opens this: how to get to the app. Needs no sign-in. */
const phoneRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: PHONE_PATH,
  beforeLoad: () => {
    // Android opens the installed app itself from the QR code; a computer has nothing to do here.
    const here = thisBrowser()
    if (here.standalone || here.kind === 'computer') throw redirect({ to: '/security', search: { view: 'push' } as never, replace: true })
  },
  component: PhonePage,
})

const activateRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/activate',
  component: ActivationPage,
})

const signOutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/sign-out',
  component: SignOutPage,
})

/** The text message's link, `/t/<code>`: the code is out of the address before the router reads it (lib/sign-out-link.ts). */
const shortSignOutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/t',
  component: ShortSignOutPage,
})

/** What every screen of a signed-in person asks first, with the console around it or not. */
async function requireSignIn({ context, location }: { context: RouterContext; location: { href: string; pathname: string } }) {
  const back = keepInvite(location.href)
  const session = await context.queryClient.ensureQueryData(sessionQuery)
  if (!session) await startWorkpassLogin(back)
  // A required second factor that is not set up yet sends the user to the
  // enrollment screen; the server decides, the client only follows.
  if (location.pathname !== '/security') {
    const enrollment = await context.queryClient.fetchQuery({ ...enrollmentQuery, staleTime: 15_000 }).catch(() => null)
    if (enrollment?.mustEnroll) throw redirect({ to: '/security' })
  }
  return { session }
}

let opening = true

function isPairingView(location: { pathname: string; searchStr: string }): boolean {
  return location.pathname === '/security' && new URLSearchParams(location.searchStr).get('view') === 'push'
}

function phonePairing() {
  const here = thisBrowser()
  return here.kind !== 'computer' && here.standalone
    ? pairingApi.current(AbortSignal.timeout(3_000)).catch(() => null)
    : Promise.resolve(null)
}

const authenticatedRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'authenticated',
  beforeLoad: async (input) => {
    const signedIn = await requireSignIn(input)
    // An approval device opens on the request waiting for it. Only as WorkPass opens: later the shell sees to it.
    if (opening) {
      opening = false
      const current = await phonePairing()
      if (current && current.state !== 'complete' && !isPairingView(input.location)) {
        throw redirect({ to: '/security', search: { view: 'push' } as never, replace: true })
      }
      if ((!current || current.state === 'complete') && await waitsHere(input.context.queryClient)) throw redirect({ to: '/a', replace: true })
    }
    return signedIn
  },
  component: AppShell,
})

/** Screens that answer a request from somewhere else: no console around them, as on the sign-in screens. */
const approvalRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'approval',
  beforeLoad: requireSignIn,
  component: Outlet,
})

const homeRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/',
  component: PortalHomePage,
})

const securityRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/security',
  component: SecurityPage,
})

const accountsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/accounts',
  component: AccountsPage,
})

const requestsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/requests',
  component: RequestsPage,
})

// Administrator screens are hidden for non-admins as a convenience only; every
// /api/admin/* call is still authorized by the backend's requireAdministrator.
const deviceRoute = createRoute({
  getParentRoute: () => approvalRoute,
  path: '/device',
  component: DevicePage,
})

const cibaRoute = createRoute({
  getParentRoute: () => approvalRoute,
  path: '/ciba',
  // The one request a mail or a notice is about.
  validateSearch: cibaSearch,
  component: CibaPage,
})

// Where an approval text leads (src/mfa/approval-delivery.ts): short, so the text stays one SMS.
const approvalsRoute = createRoute({
  getParentRoute: () => approvalRoute,
  path: '/a',
  component: ApprovalsPage,
})

const notificationsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/notifications',
  component: NotificationsPage,
})

const myAccountRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/me',
  component: MyAccountPage,
})

const myDetailsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/me/details',
  component: MyDetailsPage,
})

const activityRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/activity',
  // One activity, or the days the list is of. Dates that are none are dropped.
  validateSearch: activitySearch,
  component: ActivityPage,
})

const adminRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/admin',
  beforeLoad: ({ context, location }) => {
    if (!canOpenAdminConsole(context.session)) throw redirect({ to: '/' })
    if (location.pathname.startsWith('/admin/') && !canViewAdminNavPath(context.session, location.pathname)) throw redirect({ to: '/admin' })
  },
  component: Outlet,
  notFoundComponent: NotFoundInConsole,
})

const adminIndexRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/',
  component: AdminOverviewPage,
})

const adminUsersRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/users',
  component: UsersPage,
})

const adminUserRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/users/$id',
  component: UserDetailPage,
})

const adminSignInRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/users/$id/sign-ins/$loginId',
  component: SignInPage,
})

const adminAddressRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/network/$ip',
  component: AddressPage,
})

const adminReportsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/reports',
  component: ReportsPage,
})

const adminLocationsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/locations',
  component: LocationsPage,
})

const adminDeliveryRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/delivery',
  // The channel whose form is open, so other pages can lead straight to it.
  validateSearch: (search: Record<string, unknown>): { setup?: 'email' | 'sms' } =>
    search.setup === 'email' || search.setup === 'sms' ? { setup: search.setup } : {},
  component: DeliveryPage,
})

const adminIntegrationsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/integrations',
  // The open section. An unknown one is dropped, which shows the overview.
  validateSearch: integrationSearch,
  component: IntegrationsPage,
})

const adminGroupsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/groups',
  component: GroupsPage,
})

const adminRequestsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/access-requests',
  component: AccessRequestsAdminPage,
})

const adminAccountsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/accounts',
  component: AccountsAdminPage,
})

const adminApplicationsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/applications',
  component: ApplicationsPage,
})

const adminNewApplicationRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/applications/new',
  validateSearch: (search: Record<string, unknown>): { method?: string; type?: string } => ({
    ...(typeof search.method === 'string' ? { method: search.method } : {}),
    ...(typeof search.type === 'string' ? { type: search.type } : {}),
  }),
  component: NewIntegrationPage,
})

const adminWizardRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/applications/wizard',
  component: IntegrationWizardPage,
})

const adminApplicationRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/applications/$slug',
  component: ApplicationPage,
})

const adminPoliciesRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/policies',
  component: PoliciesPage,
})

const adminSettingsRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/settings',
  // The open section. An unknown one is dropped, which shows the first.
  validateSearch: settingsSearch,
  component: SettingsPage,
})

const adminAuditRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: '/audit',
  component: AuditPage,
})

const routeTree = rootRoute.addChildren([
  loginRoute,
  registerRoute,
  activateRoute,
  phoneRoute,
  signOutRoute,
  shortSignOutRoute,
  consentRoute,
  locationRoute,
  verifyDeviceRoute,
  logoutRoute,
  loggedOutRoute,
  errorRoute,
  approvalRoute.addChildren([deviceRoute, cibaRoute, approvalsRoute]),
  authenticatedRoute.addChildren([
    homeRoute,
    securityRoute,
    myAccountRoute,
    myDetailsRoute,
    notificationsRoute,
    activityRoute,
    requestsRoute,
    accountsRoute,
    adminRoute.addChildren([
      adminIndexRoute,
      adminUsersRoute,
      adminUserRoute,
      adminSignInRoute,
      adminAddressRoute,
      adminReportsRoute,
      adminLocationsRoute,
      adminDeliveryRoute,
      adminIntegrationsRoute,
      adminGroupsRoute,
      adminAccountsRoute,
      adminApplicationsRoute,
      adminNewApplicationRoute,
      adminWizardRoute,
      adminApplicationRoute,
      adminRequestsRoute,
      adminAuditRoute,
      adminPoliciesRoute,
      adminSettingsRoute,
    ]),
  ]),
])

export const router = createRouter({
  routeTree,
  rewrite: {
    // What the address bar shows while the sign-in screen is open.
    output: ({ url }) => {
      if (url.pathname !== '/login') return undefined
      const oq = url.searchParams.get('oq')
      const search = oq ? authorizeSearchFromSignedQuery(oq) : null
      if (!oq || !search) return undefined
      rememberSignedQuery(search, oq)
      url.pathname = AUTHORIZE_PATH
      url.search = search
      return url
    },
    // The router reads its own address back. Give it the signed request that
    // address stands for; a hard reload never gets here, it goes to the server
    // and comes back with a fresh one.
    input: ({ url }) => {
      if (url.pathname !== AUTHORIZE_PATH) return undefined
      const oq = recallSignedQuery(url.search)
      url.pathname = '/login'
      url.search = oq ? `?oq=${encodeURIComponent(oq)}` : ''
      return url
    },
  },
  context: { queryClient },
  defaultPreload: 'intent',
  defaultPendingMs: 120,
  defaultPendingMinMs: 700,
  defaultPendingComponent: LoadingScreen,
  defaultNotFoundComponent: NotFoundPage,
  defaultErrorComponent: RouteError,
})

if (typeof document !== 'undefined') {
  let checkingPairing = false
  const canOpenPairing = () => !document.hidden && !opening && !isPairingView(router.state.location) &&
    router.state.matches.some((match) => match.routeId === authenticatedRoute.id)
  const findPairingOnResume = () => {
    if (checkingPairing || !canOpenPairing()) return
    checkingPairing = true
    void phonePairing().then((status) => {
      if (status && status.state !== 'complete' && canOpenPairing()) {
        return router.navigate({ to: '/security', search: { view: 'push' } as never, replace: true })
      }
    }).finally(() => { checkingPairing = false })
  }
  const pageRestored = (event: PageTransitionEvent) => { if (event.persisted) findPairingOnResume() }
  document.addEventListener('visibilitychange', findPairingOnResume)
  window.addEventListener('pageshow', pageRestored)
  import.meta.hot?.dispose(() => {
    document.removeEventListener('visibilitychange', findPairingOnResume)
    window.removeEventListener('pageshow', pageRestored)
  })
}

/** Whether the screen showing now is one that needs a sign-in. */
export const inSignedInScreen = () =>
  router.state.matches.some((match) => match.routeId === authenticatedRoute.id || match.routeId === approvalRoute.id)

// Restart the same authorization request with fresh page state and no held password.
onSessionEnded((reason) => {
  if (reason === 'ended') {
    if (inSignedInScreen()) {
      const { pathname, search, hash } = window.location
      void startWorkpassLogin(`${pathname}${search}${hash}`)
    }
    return
  }
  signInRefused(reason)
  const again = reason === 'challenge_terminated' || reason === 'too_many_misses'
  if (again && router.state.matches.some((match) => match.routeId === loginRoute.id)) {
    window.location.reload()
    return
  }
  if (again && router.state.matches.some((match) => match.routeId === verifyDeviceRoute.id)) {
    const target = resumableRequest(new URLSearchParams(window.location.search).get('next'))
    void leaveFor(target ?? workpassLoginUrl(undefined))
    return
  }
  if (router.state.matches.some((match) => match.routeId === authenticatedRoute.id)) {
    const { pathname, search, hash } = window.location
    void startWorkpassLogin(`${pathname}${search}${hash}`)
  }
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
