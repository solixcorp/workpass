import { cn } from "cn"

/**
 * Noon's placeholder: a still block in the shape of what is loading. It does not pulse (the spinner
 * is the one loop), so a page of placeholders reads calmer than the content it stands in for.
 */
function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="skeleton" aria-hidden="true" className={cn("rounded-sm bg-surface-2", className)} {...props} />
}

export { Skeleton }
