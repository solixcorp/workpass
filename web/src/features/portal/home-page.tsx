import { useQuery } from '@tanstack/react-query'
import { AppWindowIcon, ExternalLinkIcon, HandHelpingIcon } from 'lucide-react'
import { useState } from 'react'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { RequestAppDialog } from '@/features/me/request-app-dialog'
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from '@/components/ui/empty'
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemMedia,
  ItemTitle,
} from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { applicationsQuery, sessionQuery, type PortalApplication } from '@/lib/queries'

const PROTOCOL_LABELS: Record<string, string> = {
  bookmark: '링크',
  saml: 'SAML',
  wsfed: 'WS-Fed',
  oidc: 'OIDC',
  swa: 'SWA',
}

function groupByCategory(applications: PortalApplication[]) {
  const groups = new Map<string, PortalApplication[]>()
  for (const application of applications) {
    const key = application.categoryGroup?.trim() || '앱'
    groups.set(key, [...(groups.get(key) ?? []), application])
  }
  return [...groups.entries()]
}

/**
 * One app tile: Noon's resting card (hairline, 16px radius) that tints under the pointer when it opens
 * the app. The icon is a 40px square with a hairline, so a white logo keeps its edge on the white page.
 */
function ApplicationItem({ application }: { application: PortalApplication }) {
  const content = (
    <>
      <ItemMedia variant="image">
        {application.icon ? (
          <img src={application.icon} alt="" loading="lazy" />
        ) : (
          <AppWindowIcon className="size-5 text-ink-3" />
        )}
      </ItemMedia>
      <ItemContent className="gap-0.5">
        <ItemTitle>{application.name}</ItemTitle>
        {application.description ? (
          <ItemDescription className="text-xs text-ink-3">{application.description}</ItemDescription>
        ) : null}
      </ItemContent>
      <ItemActions className="gap-1.5 text-xs text-ink-3">
        <span>{PROTOCOL_LABELS[application.protocol] ?? application.protocol}</span>
        {application.launchUrl ? <ExternalLinkIcon className="size-3.5" /> : null}
      </ItemActions>
    </>
  )

  if (!application.launchUrl) {
    return <Item variant="outline" className="p-4">{content}</Item>
  }
  return (
    <Item variant="outline" className="p-4" asChild>
      <a href={application.launchUrl} target="_blank" rel="noopener noreferrer">
        {content}
      </a>
    </Item>
  )
}

export function PortalHomePage() {
  const { data: session } = useQuery(sessionQuery)
  const { data: applications, isPending, error } = useQuery(applicationsQuery)
  const [requesting, setRequesting] = useState(false)
  const firstName = session?.user.name?.split(' ')[0] ?? ''

  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-8">
      <PageHeader
        title={firstName ? `${firstName}님, 안녕하세요` : '내 앱'}
        description="내 계정으로 쓸 수 있는 앱을 여기서 바로 열어요."
        actions={
          <Button variant="outline" onClick={() => setRequesting(true)}>
            <HandHelpingIcon data-icon="inline-start" />
            앱 요청
          </Button>
        }
      />
      <RequestAppDialog open={requesting} onOpenChange={setRequesting} />

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>앱 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <div className="grid gap-3 sm:grid-cols-2">
          {Array.from({ length: 4 }, (_, index) => (
            <Skeleton key={index} className="h-[74px] rounded-lg" />
          ))}
        </div>
      ) : applications.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <AppWindowIcon />
            </EmptyMedia>
            <EmptyTitle>사용할 수 있는 앱이 없어요</EmptyTitle>
            <EmptyDescription>
              관리자가 앱을 등록하거나 접근 권한을 부여하면 여기에 표시돼요.
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        groupByCategory(applications).map(([category, items]) => (
          <section key={category} className="flex flex-col gap-3">
            <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{category}</h2>
            <ItemGroup className="grid gap-3 sm:grid-cols-2">
              {items.map((application) => (
                <ApplicationItem key={application.slug} application={application} />
              ))}
            </ItemGroup>
          </section>
        ))
      )}
    </div>
  )
}
