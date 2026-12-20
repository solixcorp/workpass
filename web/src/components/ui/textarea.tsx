import * as React from "react"
import { cn } from "cn"
import { Textarea as NoonTextarea } from "noon-ui"

/** Noon's boxed multi-line field (80px at least, resizable up and down). */
function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return <NoonTextarea data-slot="textarea" className={cn("block", className)} {...props} />
}

export { Textarea }
