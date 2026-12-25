import { cn } from 'cn'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation, useNavigate, useParams } from '@tanstack/react-router'
import { ChevronLeftIcon, PencilIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ApiError, apiFetch } from '@/lib/api'
import { deleteMessage, type DeleteResult } from '@/lib/application-delete'
import { appCapabilities, integrationQuery, PROTOCOL_LABELS } from '@/lib/integrations'
import { useAdminAccess } from '@/lib/use-admin-access'
import { ApplicationEditDialog, type EditableApplication } from '../application-edit-dialog'
import { RowMenu } from '@/features/security/row'
import { AppBasics } from './app-basics'
import { AppLogPanel } from './app-log-panel'
import { AppUsagePanel } from './app-usage-panel'
import { EntitlementsPanel } from './entitlements-panel'
import { ProvisioningPanel } from './provisioning-panel'
import { SignOnPanel } from './sign-on-panel'
import { TOUCH } from '@/features/portal/touch'

type AdminApplication = EditableApplication & {
  enabled: boolean
  description: string
  categoryGroup: string | null
  hideFromDashboard?: boolean
}

const TABS = ['usage', 'log', 'sign-on', 'entitlements', 'provisioning'] as const
/** `assignments` is where links of older screens point: who may use the app is at the top of the page. */
export type AppTab = (typeof TABS)[number] | 'assignments'

const TAB_LABELS = { usage: '사용자', log: '로그', 'sign-on': '연동 설정', entitlements: '앱 안의 권한', provisioning: '계정 자동 생성' } as const

/** One app: what one usually changes on top, its connection below. The open tab is in the address (`#provisioning`). */
export function ApplicationPage() {
  const { slug } = useParams({ strict: false }) as { slug: string }
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const hash = useLocation({ select: (location) => location.hash })
  const { can } = useAdminAccess()
  const [editing, setEditing] = useState<EditableApplication | null>(null)
  const [confirmDelete, setConfirmDelete] = useState(false)

  const key = ['admin', 'application', slug] as const
  const { data, isPending, error } = useQuery({
    queryKey: key,
    queryFn: async () => (await apiFetch<{ application: AdminApplication }>(`/api/admin/applications/${slug}`)).application,
  })

  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: key })
    await queryClient.invalidateQueries({ queryKey: ['admin', 'applications'] })
  }

  // Only the client itself says whether an OIDC app is an API service, which nobody signs in to.
  const integration = useQuery({ ...integrationQuery(slug), enabled: data?.protocol === 'oidc' })

  const remove = useMutation({
    mutationFn: () => apiFetch<DeleteResult>(`/api/admin/applications/${slug}`, { method: 'DELETE' }),
    onSuccess: async (result) => {
      toast.success(deleteMessage(result))
      // Away first: asking again for what this page shows would only find that it is gone.
      await navigate({ to: '/admin/applications' })
      await queryClient.invalidateQueries({ queryKey: ['admin', 'applications'] })
    },
    onError: (cause: unknown) => {
      setConfirmDelete(false)
      toast.error(cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '앱을 삭제하지 못했어요.')
    },
  })

  if (error) {
    return (
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-4 pt-6">
        <Alert variant="destructive">
          <AlertDescription>앱을 불러오지 못했어요.</AlertDescription>
        </Alert>
        <div>
          <Button asChild variant="outline">
            <Link to="/admin/applications">앱 목록으로</Link>
          </Button>
        </div>
      </div>
    )
  }
  if (isPending) {
    return (
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-8 pt-6">
        <Skeleton className="h-24 rounded-lg" />
        <Skeleton className="h-64 rounded-lg" />
      </div>
    )
  }

  const app = data
  const icon = app.iconKey ? `/application/${app.slug}/icon` : app.iconUrl
  const protectedApp = app.protected === true
  const service = integration.data?.oidc?.applicationType === 'service'
  const capable = appCapabilities(app.protocol, integration.data?.oidc?.applicationType)
  // A link has nothing to connect: its address is above.
  const link = app.protocol === 'bookmark'
  const shown = TABS.filter((entry) => (entry === 'entitlements' ? capable.entitlements : entry === 'sign-on' ? !link : true))
  const tab = shown.find((entry) => entry === (hash === 'assignments' ? 'sign-on' : hash)) ?? 'usage'
  const linkedPerson = hash.startsWith('usage/') ? hash.slice('usage/'.length) : undefined
  const showTab = (value: string) => void navigate({ to: '/admin/applications/$slug', params: { slug }, hash: value === 'usage' ? '' : value, replace: true, resetScroll: false })
  const editable = can('PATCH', `/api/admin/applications/${app.slug}`)

  return (
    <div className={cn('mx-auto flex w-full max-w-4xl flex-col gap-6', TOUCH)}>
      <div className="flex flex-col gap-2 pt-6">
        <Button variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2 max-sm:min-h-10" asChild>
          <Link to="/admin/applications">
            <ChevronLeftIcon data-icon="inline-start" />앱 목록
          </Link>
        </Button>
        <PageHeader
          className="pt-0"
          title={
            <span className="flex min-w-0 items-center gap-3">
              <span className="flex size-10 shrink-0 items-center justify-center overflow-hidden rounded-md border bg-card">
                {icon ? <img src={icon} alt="" className="size-full object-contain p-1.5" /> : <span className="text-md font-semibold text-ink-2">{app.name.slice(0, 1)}</span>}
              </span>
              <span className="truncate">{app.name}</span>
            </span>
          }
          description={
            <span className="flex flex-wrap items-center gap-2 text-[13px] text-ink-3">
              {app.enabled ? null : <Badge variant="outline">꺼짐</Badge>}
              {app.hideFromDashboard ? <Badge variant="outline">앱 목록에서 숨김</Badge> : null}
              {protectedApp ? <Badge variant="secondary">기본 앱</Badge> : null}
              <span>
                {PROTOCOL_LABELS[app.protocol] ?? app.protocol} · <span className="font-mono">{app.slug}</span>
              </span>
            </span>
          }
          actions={
            editable ? (
              <>
                <Button variant="outline" className="max-sm:min-h-10" onClick={() => setEditing(app)}>
                  <PencilIcon data-icon="inline-start" />
                  정보 편집
                </Button>
                {protectedApp ? null : (
                  <RowMenu label={app.name}>
                    <DropdownMenuItem variant="destructive" disabled={app.enabled} onSelect={() => setConfirmDelete(true)}>
                      {app.enabled ? '삭제 (먼저 앱을 꺼요)' : '앱 삭제'}
                    </DropdownMenuItem>
                  </RowMenu>
                )}
              </>
            ) : undefined
          }
        />
      </div>

      <AppBasics app={app} service={service} onChanged={refresh} />

      <Tabs
        value={tab}
        onValueChange={showTab}
        className="gap-4"
      >
        {shown.length > 1 ? (
          // Five do not fit a phone: the row is moved sideways.
          <div className="max-w-full overflow-x-auto [scrollbar-width:none]">
            <TabsList className="max-w-none">
              {shown.map((entry) => (
                <TabsTrigger key={entry} value={entry}>
                  {TAB_LABELS[entry]}
                </TabsTrigger>
              ))}
            </TabsList>
          </div>
        ) : null}
        <TabsContent value="usage">
          <AppUsagePanel key={app.slug} slug={app.slug} bookmark={link} linkedPerson={linkedPerson} clearLinkedPerson={() => showTab('usage')} />
        </TabsContent>
        <TabsContent value="log">
          <AppLogPanel key={app.slug} slug={app.slug} openPerson={(id) => showTab(`usage/${id}`)} />
        </TabsContent>
        <TabsContent value="sign-on">
          <SignOnPanel slug={app.slug} protocol={app.protocol} launchUrl={app.launchUrl} builtIn={protectedApp} />
        </TabsContent>
        <TabsContent value="entitlements">
          <EntitlementsPanel slug={app.slug} />
        </TabsContent>
        <TabsContent value="provisioning">
          <ProvisioningPanel slug={app.slug} />
        </TabsContent>
      </Tabs>

      <ApplicationEditDialog app={editing} onClose={() => { setEditing(null); void refresh() }} />

      <ConfirmDialog
        open={confirmDelete}
        title={`${app.name} 앱을 삭제할까요?`}
        description="포털에서 사라지고, 이 앱의 로그인 연동(클라이언트, 서비스 제공자 등)도 함께 지워져요. 되돌릴 수 없어요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => remove.mutate()}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  )
}
