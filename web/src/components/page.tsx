import { PageHeader as NoonPageHeader, type PageHeaderProps } from 'noon-ui'
import { cn } from 'cn'

export type { PageHeaderProps }

/**
 * Noon's page header: a 28px title (24px on phones), one muted line under it, actions on the right.
 * Pages stack their parts with a flex gap, so the header's own bottom margin is dropped here. The title takes
 * only the width it needs, so on a phone a button stays beside it instead of falling between title and text.
 */
export function PageHeader({ className, ...props }: PageHeaderProps) {
  return <NoonPageHeader className={cn('mb-0 [&_h1]:basis-auto!', className)} {...props} />
}
