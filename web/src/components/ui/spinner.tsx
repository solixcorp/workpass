import * as React from "react"
import { cn } from "cn"
import { Spinner as NoonSpinner } from "noon-ui"

/**
 * Noon's 16px ring in the current colour: the one looping motion, only while something is loading.
 * It announces itself as a status ("불러오는 중"); pass aria-hidden when a label beside it says it.
 */
function Spinner({ className, ...props }: React.ComponentProps<typeof NoonSpinner>) {
  return <NoonSpinner data-slot="spinner" className={cn("shrink-0", className)} {...props} />
}

export { Spinner }
