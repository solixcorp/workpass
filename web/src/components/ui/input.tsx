import * as React from "react"
import { cn } from "cn"
import { Input as NoonInput } from "noon-ui"

/** Noon's 36px field: 10px radius, a soft ring on focus, red border when aria-invalid. */
function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <NoonInput
      type={type}
      data-slot="input"
      className={cn(
        "file:mr-2 file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-ink",
        "read-only:bg-tint",
        className
      )}
      {...props}
    />
  )
}

export { Input }
