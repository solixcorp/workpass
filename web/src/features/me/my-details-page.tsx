import { useQuery } from '@tanstack/react-query'
import { cn } from 'cn'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { detailSections, myDetailsQuery, type DetailSection } from './my-details'

/** Everything else kept about the person, to read. Changing it is the administrator's. */
export function MyDetailsPage() {
  const details = useQuery(myDetailsQuery)
  const sections = details.data ? detailSections(details.data) : []

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <div className="flex flex-col gap-2">
        <BackLink to="/me">내 정보</BackLink>
        <PageHeader className="pt-0" title="추가 정보" description="내 계정에 등록된 정보예요. 바꿀 내용이 있으면 관리자에게 알려 주세요." />
      </div>

      {details.data ? (
        sections.length ? (
          sections.map((section) => <Section key={section.id} section={section} />)
        ) : (
          <Empty className="flex-none rounded-lg border">
            <EmptyHeader>
              <EmptyTitle>아직 등록된 정보가 없어요</EmptyTitle>
              <EmptyDescription>관리자가 정보를 등록하면 여기에서 볼 수 있어요.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        )
      ) : details.isError ? (
        <Empty role="alert" className="flex-none rounded-lg border">
          <EmptyHeader>
            <EmptyTitle>추가 정보를 불러오지 못했어요</EmptyTitle>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" size="sm" className="max-md:min-h-10" disabled={details.isFetching} onClick={() => details.refetch()}>
              다시 시도
            </Button>
          </EmptyContent>
        </Empty>
      ) : (
        <div role="status" aria-label="불러오는 중">
          <Skeleton className="h-40 w-full rounded-lg" />
        </div>
      )}
    </div>
  )
}

/** One group, its names beside their values (above them on a phone). An attribute's name is a machine name and is shown as one. */
function Section({ section }: { section: DetailSection }) {
  const heading = `details-${section.id}`
  return (
    <section aria-labelledby={heading} className="flex flex-col gap-3">
      <h2 id={heading} className="text-md font-semibold tracking-[-0.01em] text-ink">
        {section.title}
      </h2>
      <dl className="flex flex-col divide-y rounded-lg border bg-card">
        {section.rows.map((row) => (
          <div key={row.key} className="grid min-h-13 content-center gap-0.5 px-5 py-3 sm:grid-cols-[10rem_minmax(0,1fr)] sm:items-baseline sm:gap-4">
            <dt className={cn('min-w-0 text-[13px] leading-[1.55] wrap-anywhere text-ink-2', section.id === 'attributes' && 'font-mono text-xs')}>{row.label}</dt>
            <dd className="min-w-0 text-sm leading-[1.45] wrap-anywhere whitespace-pre-wrap text-ink">{row.value}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}
