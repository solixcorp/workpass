import { useQuery } from '@tanstack/react-query'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { CheckSection } from './check-section'
import { ModeSection } from './mode-section'
import { PlacesSection } from './places-section'
import { ScopeRules } from './scope-rules'
import { locationQuery } from './use-location'

/** Where people may sign in from: whether that is limited now, the places, and how a sign-in is checked against them. */
export function LocationsPage() {
  const { data: view, isPending, isFetching, refetch } = useQuery(locationQuery)
  // A rule of an app is checked in the same way, even while the organization's own limit is off.
  const checking = view && (view.policy.mode !== 'off' || Boolean(view.appRules?.length))
  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-9">
      <PageHeader title="로그인 위치" description="정해 둔 장소에서만 로그인할 수 있게 해요." />
      {view ? (
        <>
          <ModeSection view={view} />
          <PlacesSection view={view} />
          {checking ? <CheckSection view={view} /> : null}
          <ScopeRules view={view} />
        </>
      ) : isPending ? (
        <>
          <Skeleton className="h-52 rounded-lg" />
          <Skeleton className="h-28 rounded-lg" />
        </>
      ) : (
        <Alert variant="destructive">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            로그인 위치를 불러오지 못했어요.
            <Button variant="outline" size="sm" disabled={isFetching} onClick={() => void refetch()}>
              다시 불러오기
            </Button>
          </AlertDescription>
        </Alert>
      )}
    </div>
  )
}
