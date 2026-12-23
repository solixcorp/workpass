import * as React from "react"
import { cn } from "cn"
import { Alert as NoonAlert, AlertDescription as NoonAlertDescription, AlertTitle as NoonAlertTitle, type AlertTone } from "noon-ui"

/**
 * Noon's callout: a faint tint, no border and no edge stripe. An icon as the first child sits in its
 * own column; the title takes the tone's colour and the description stays muted.
 *   default (neutral tint) · destructive → danger · warning → warn · success → ok · info
 */
type AlertVariant = "default" | "destructive" | "warning" | "success" | "info"

const TONES: Record<AlertVariant, AlertTone | undefined> = {
  default: undefined,
  destructive: "danger",
  warning: "warn",
  success: "ok",
  info: "info",
}

function Alert({
  className,
  variant = "default",
  ...props
}: React.ComponentProps<"div"> & { variant?: AlertVariant | null }) {
  const box = React.useRef<HTMLDivElement>(null)
  // In a dialog that scrolls, what went wrong can be under its buttons: bring it out, also when the same
  // thing goes wrong again. `scroll-py` on the dialog (surfaces.ts) keeps it clear of title and buttons.
  React.useEffect(() => {
    const dialog = variant === "destructive" ? box.current?.closest<HTMLElement>("[role=dialog]") : null
    if (!dialog) return
    const show = () => box.current?.scrollIntoView({ block: "nearest" })
    const later = () => requestAnimationFrame(show)
    // Not for one that was there when the dialog opened: the focus is not inside yet.
    if (dialog.contains(document.activeElement)) show()
    dialog.addEventListener("submit", later)
    return () => dialog.removeEventListener("submit", later)
  }, [variant])
  return (
    <NoonAlert
      ref={box}
      data-slot="alert"
      data-variant={variant}
      role="alert"
      tone={TONES[variant ?? "default"]}
      className={cn(
        "group/alert relative w-full text-left has-data-[slot=alert-action]:pr-24 *:[svg]:shrink-0 *:[svg:not([class*='size-'])]:size-4",
        className
      )}
      {...props}
    />
  )
}

function AlertTitle({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <NoonAlertTitle
      data-slot="alert-title"
      className={cn("[&_a]:underline [&_a]:underline-offset-3", className)}
      {...props}
    />
  )
}

function AlertDescription({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <NoonAlertDescription
      data-slot="alert-description"
      className={cn(
        "text-pretty [&_a]:text-ink [&_a]:underline [&_a]:underline-offset-3 [&_p:not(:last-child)]:mb-2",
        className
      )}
      {...props}
    />
  )
}

/** A small button at the alert's top-right (the alert keeps room for it). */
function AlertAction({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="alert-action"
      className={cn("absolute top-1/2 right-3 flex -translate-y-1/2 items-center gap-1.5", className)}
      {...props}
    />
  )
}

export { Alert, AlertTitle, AlertDescription, AlertAction, type AlertVariant }
