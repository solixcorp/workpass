import { useQuery } from '@tanstack/react-query'
import { Badge } from '@/components/ui/badge'
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { serverFeatures, type ServerFeature } from './overview'
import type { SectionValue } from './sections'
import type { Status } from './types'

export const statusQuery = { queryKey: ['admin', 'integrations', 'status'], queryFn: () => apiFetch<Status>('/api/admin/integrations/status') }

/** What only the server's own settings switch, for one section. Nothing while it is not known. */
export function ServerFeatures({ tab }: { tab: SectionValue }) {
  const status = useQuery(statusQuery)
  if (!status.data) return null
  return <ServerFeatureList features={serverFeatures(status.data, formatDateTime).filter((feature) => feature.tab === tab)} />
}

export function ServerFeatureList({ features }: { features: readonly ServerFeature[] }) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-col overflow-hidden rounded-lg border">
        {features.map((feature) => (
          <Item key={feature.title} className="min-h-11 flex-nowrap rounded-none border-x-0 border-t-0 border-b-border last:border-b-0">
            <ItemContent className="min-w-0">
              <ItemTitle>
                {feature.title}
                <span className="text-xs font-normal text-ink-3">{feature.protocol}</span>
              </ItemTitle>
              {feature.details.length ? <ItemDescription className="tabular-nums">{feature.details.join(' · ')}</ItemDescription> : null}
            </ItemContent>
            <ItemActions className="shrink-0">
              {feature.state === 'off' ? (
                <span className="text-xs text-ink-3">꺼짐</span>
              ) : feature.state === 'on' ? (
                <Badge variant="success">켜짐</Badge>
              ) : (
                <Badge variant="warning">설정 부족</Badge>
              )}
            </ItemActions>
          </Item>
        ))}
      </div>
      <p className="text-xs text-ink-3">
        켜고 끄기는 서버 관리자가 해요.{features.some((feature) => feature.state === 'incomplete') ? ' ‘설정 부족’은 필요한 값이 빠졌다는 뜻이에요.' : ''}
      </p>
    </div>
  )
}
