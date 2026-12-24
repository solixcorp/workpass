import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { AppWindowIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { BackLink } from '@/components/back-link'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { scopeLabel } from '@/features/approvals/scopes'
import { Facts } from '@/features/security/facts'
import { LinkRow, ROW_BUTTON, Rows } from '@/features/security/row'
import { apiFetch } from '@/lib/api'
import { formatDateTime, formatDay } from '@/lib/format'

type Connected = { clientId: string; slug: string | null; applicationName: string; activeTokens: number; lastIssuedAt: string | null; consentGrantedAt: string | null; scopes: string[] }

/** This portal itself is how the person got here, not an app they let in. */
const PORTAL = 'workpass-dashboard'
const SHOWN = 3

function useConnectedApps() {
  const query = useQuery({ queryKey: ['me', 'connected-apps'], queryFn: () => apiFetch<{ apps: Connected[] }>('/api/me/connected-apps') })
  const apps = (query.data?.apps ?? []).filter((app) => app.slug !== PORTAL).sort((a, b) => (b.lastIssuedAt ?? '').localeCompare(a.lastIssuedAt ?? ''))
  return { ...query, apps }
}

const usedText = (app: Connected) => (app.lastIssuedAt ? `${formatDay(app.lastIssuedAt)} 마지막 로그인` : '지금은 로그인되어 있지 않아요')

const AppRow = ({ app }: { app: Connected }) => <LinkRow icon={AppWindowIcon} title={app.applicationName} hint={usedText(app)} search={{ view: 'apps', id: app.clientId }} />

/** On the security page: the apps used last. Someone who has let none in sees nothing of it. */
export function ConnectedAppRows() {
  const { apps, error } = useConnectedApps()
  if (!apps.length && !error) return null
  return (
    <section aria-labelledby="security-apps" className="flex flex-col gap-3">
      <h2 id="security-apps" className="text-md font-semibold tracking-[-0.01em] text-ink">
        연결된 앱
      </h2>
      {error ? (
        <LoadError />
      ) : (
        <Rows>
          {apps.slice(0, SHOWN).map((app) => (
            <AppRow key={app.clientId} app={app} />
          ))}
          {apps.length > SHOWN ? <LinkRow title="연결된 앱 모두 보기" count={`${apps.length}개`} search={{ view: 'apps' }} /> : null}
        </Rows>
      )}
    </section>
  )
}

const LoadError = () => (
  <Alert variant="destructive">
    <AlertDescription>연결된 앱을 불러오지 못했어요.</AlertDescription>
  </Alert>
)

/** All apps this account signs in to, or the one named by `id`. */
export function ConnectedAppsPage({ id }: { id: string | null }) {
  const { apps, error, isPending } = useConnectedApps()
  const app = id ? apps.find((entry) => entry.clientId === id) : undefined
  if (app) return <ConnectedApp app={app} many={apps.length > SHOWN} />
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader className="pt-0" title="연결된 앱" description="내 계정으로 로그인하도록 허용한 앱이에요." />
      </div>
      {isPending ? (
        <Skeleton className="h-40 rounded-lg" />
      ) : error ? (
        <LoadError />
      ) : (
        <>
          {id ? <p className="text-[13px] text-ink-2">찾는 앱은 연결되어 있지 않아요.</p> : null}
          {apps.length ? (
            <Rows>
              {apps.map((entry) => (
                <AppRow key={entry.clientId} app={entry} />
              ))}
            </Rows>
          ) : id ? null : (
            <p className="text-[13px] text-ink-2">내 계정으로 로그인하도록 허용한 앱이 없어요.</p>
          )}
        </>
      )}
    </div>
  )
}

/** What one app may do with the account, and taking that back. */
function ConnectedApp({ app, many }: { app: Connected; many: boolean }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [asking, setAsking] = useState(false)
  const disconnect = useMutation({
    mutationFn: () => apiFetch(`/api/me/connected-apps/${encodeURIComponent(app.clientId)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('연결을 해제했어요.')
      await navigate({ to: '/security', search: (many ? { view: 'apps' } : {}) as never, replace: true })
      await queryClient.invalidateQueries({ queryKey: ['me', 'connected-apps'] })
    },
    onError: () => {
      setAsking(false)
      toast.error('연결을 해제하지 못했어요.')
    },
  })
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security" search={many ? { view: 'apps' } : {}}>
          {many ? '연결된 앱' : '보안'}
        </BackLink>
        <PageHeader
          className="pt-0"
          title={app.applicationName}
          actions={
            <Button variant="destructive-ghost" className={ROW_BUTTON} onClick={() => setAsking(true)}>
              연결 해제
            </Button>
          }
        />
      </div>
      <div className="rounded-lg border px-4 py-4">
        <Facts
          items={[
            { label: '마지막 로그인', value: app.lastIssuedAt ? formatDateTime(app.lastIssuedAt) : null },
            ...(app.consentGrantedAt ? [{ label: '허용한 날', value: formatDateTime(app.consentGrantedAt) }] : []),
          ]}
        />
      </div>
      <section className="flex flex-col gap-3">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">이 앱이 할 수 있는 일</h2>
        <Rows>
          {(app.scopes.length ? app.scopes : ['openid']).map((scope) => {
            const { title, description } = scopeLabel(scope)
            return (
              <li key={scope} className="flex flex-col px-4 py-3">
                <span className="text-sm font-medium wrap-anywhere text-ink">{title}</span>
                {description ? <span className="text-[13px] break-keep text-ink-2">{description}</span> : null}
              </li>
            )
          })}
        </Rows>
      </section>
      <ConfirmDialog
        open={asking}
        title={`${app.applicationName} 연결을 해제할까요?`}
        description="이 앱이 받아 둔 접근 권한과 내 허용 기록이 지워져요. 다시 쓰려면 앱을 열 때 새로 허용해야 해요."
        confirmLabel="연결 해제"
        pending={disconnect.isPending}
        onConfirm={() => disconnect.mutate()}
        onCancel={() => setAsking(false)}
      />
    </div>
  )
}
