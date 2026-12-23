import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation, useNavigate, useParams } from '@tanstack/react-router'
import { ChevronLeftIcon, PencilIcon, ShieldCheckIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ApiError, apiFetch } from '@/lib/api'
import { deleteMessage, type DeleteResult } from '@/lib/application-delete'
import { appCapabilities, canHoldRules, gateSubject, integrationQuery, PROTOCOL_LABELS } from '@/lib/integrations'
import { useAdminAccess } from '@/lib/use-admin-access'
import { AppPolicyDialog } from '../app-policy-dialog'
import { ApplicationEditDialog, type EditableApplication } from '../application-edit-dialog'
import { AssignmentPanel } from './assignment-panel'
import { DeleteButton } from './delete-button'
import { EntitlementsPanel } from './entitlements-panel'
import { ProvisioningPanel } from './provisioning-panel'
import { SignOnPanel } from './sign-on-panel'

type AdminApplication = EditableApplication & {
  enabled: boolean
  description: string
  categoryGroup: string | null
}

const TABS = ['sign-on', 'assignments', 'entitlements', 'provisioning'] as const
export type AppTab = (typeof TABS)[number]

/** One app: its state, its sign-in connection, and who may open it. The open tab is in the address (`#provisioning`). */
export function ApplicationPage() {
  const { slug } = useParams({ strict: false }) as { slug: string }
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const hash = useLocation({ select: (location) => location.hash })
  const { can } = useAdminAccess()
  const [editing, setEditing] = useState<EditableApplication | null>(null)
  const [policyOpen, setPolicyOpen] = useState(false)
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

  const toggle = useMutation({
    mutationFn: (enabled: boolean) => apiFetch(`/api/admin/applications/${slug}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: refresh,
    onError: (cause: unknown) =>
      toast.error(cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '상태를 바꾸지 못했어요.'),
  })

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
  const capable = appCapabilities(app.protocol, integration.data?.oidc?.applicationType)
  const shown: Record<AppTab, boolean> = { 'sign-on': true, assignments: capable.assignment, entitlements: capable.entitlements, provisioning: true }
  const tab = TABS.find((entry) => entry === hash && shown[entry]) ?? 'sign-on'
  const editable = can('PATCH', `/api/admin/applications/${app.slug}`)
  const policies = capable.assignment && can('PUT', '/api/admin/app-access-policies')

  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-8">
      <div className="flex flex-col gap-2 pt-6">
        <Button variant="ghost" size="sm" className="-ml-2.5 w-fit text-ink-2" asChild>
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
            <span className="flex flex-wrap items-center gap-2">
              <Badge variant={app.enabled ? 'secondary' : 'outline'}>{app.enabled ? '활성' : '비활성'}</Badge>
              <Badge variant="outline">{PROTOCOL_LABELS[app.protocol] ?? app.protocol}</Badge>
              <span className="font-mono text-[13px] text-ink-3">{app.slug}</span>
            </span>
          }
          actions={
            <>
              {editable ? (
                <>
                  <Switch
                    aria-label={`${app.name} 사용`}
                    checked={app.enabled}
                    disabled={toggle.isPending || protectedApp}
                    onCheckedChange={(enabled) => toggle.mutate(enabled)}
                  />
                  <Button variant="outline" onClick={() => setEditing(app)}>
                    <PencilIcon data-icon="inline-start" />
                    정보 편집
                  </Button>
                </>
              ) : null}
              {policies ? (
                <Button variant="outline" onClick={() => setPolicyOpen(true)}>
                  <ShieldCheckIcon data-icon="inline-start" />
                  접근 정책
                </Button>
              ) : null}
              {protectedApp ? (
                <Badge variant="secondary">기본 앱</Badge>
              ) : editable ? (
                <DeleteButton
                  label={`${app.name} 삭제`}
                  on={app.enabled}
                  disabled={toggle.isPending}
                  onClick={() => setConfirmDelete(true)}
                />
              ) : null}
            </>
          }
        />
      </div>

      <Tabs
        value={tab}
        onValueChange={(value) => void navigate({ to: '/admin/applications/$slug', params: { slug }, hash: value === 'sign-on' ? '' : value, replace: true, resetScroll: false })}
        className="gap-6"
      >
        <TabsList>
          <TabsTrigger value="sign-on">로그인 방식</TabsTrigger>
          {shown.assignments ? <TabsTrigger value="assignments">할당</TabsTrigger> : null}
          {shown.entitlements ? <TabsTrigger value="entitlements">권한</TabsTrigger> : null}
          <TabsTrigger value="provisioning">프로비저닝</TabsTrigger>
        </TabsList>
        <TabsContent value="sign-on">
          <SignOnPanel slug={app.slug} protocol={app.protocol} launchUrl={app.launchUrl} builtIn={protectedApp} />
        </TabsContent>
        <TabsContent value="assignments">
          <AssignmentPanel slug={app.slug} takesGroups={canHoldRules(gateSubject(app.protocol, app.binding))} />
        </TabsContent>
        <TabsContent value="entitlements">
          <EntitlementsPanel slug={app.slug} />
        </TabsContent>
        <TabsContent value="provisioning">
          <ProvisioningPanel slug={app.slug} />
        </TabsContent>
      </Tabs>

      <ApplicationEditDialog app={editing} onClose={() => { setEditing(null); void refresh() }} />
      <AppPolicyDialog app={policyOpen ? app : null} onClose={() => setPolicyOpen(false)} />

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
