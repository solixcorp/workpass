import { PageHeader as NoonPageHeader, type PageHeaderProps } from 'noon-ui'
import { cn } from 'cn'

export type { PageHeaderProps }

/**
 * Noon's page header: a 28px title (24px on phones), one muted line under it, actions on the right.
 * Pages stack their parts with a flex gap, so the header's own bottom margin is dropped here.
 */
export function PageHeader({ className, ...props }: PageHeaderProps) {
  return <NoonPageHeader className={cn('mb-0', className)} {...props} />
}
