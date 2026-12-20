import * as React from "react"
import { cn } from "cn"
import { Badge as NoonBadge, type BadgeTone } from "noon-ui"

/**
 * Noon's 20px label: counts, states. Colour only when the state means something.
 *   default (filled ink) · secondary (muted, also the look for plain labels) · outline
 *   destructive → danger · warning → warn · success → ok · info
 * No pill with a dot inside (house rule): one Badge, or a <Dot> and plain text in a list.
 */
type BadgeVariant = "default" | "secondary" | "outline" | "ghost" | "link" | "destructive" | "warning" | "success" | "info"

const TONES: Record<BadgeVariant, BadgeTone | undefined> = {
  default: "default",
  secondary: "secondary",
  outline: "outline",
  ghost: undefined,
  link: undefined,
  destructive: "danger",
  warning: "warn",
  success: "ok",
  info: "info",
}

function badgeVariants({ variant = "default", className }: { variant?: BadgeVariant | null; className?: string } = {}) {
  return cn(
    "w-fit overflow-hidden [&>svg]:pointer-events-none [&>svg]:size-3!",
    variant === "ghost" && "bg-transparent text-ink-2",
    variant === "link" && "bg-transparent text-ink underline-offset-4 hover:underline",
    "[a]:transition-colors [a]:hover:opacity-80 focus-visible:outline-none focus-visible:shadow-(--focus-ring)",
    className
  )
}

function Badge({
  className,
  variant = "default",
  asChild = false,
  ...props
}: React.ComponentProps<"span"> & { variant?: BadgeVariant | null; asChild?: boolean }) {
  return (
    <NoonBadge
      data-slot="badge"
      data-variant={variant}
      tone={TONES[variant ?? "default"]}
      asChild={asChild}
      className={badgeVariants({ variant, className })}
      {...props}
    />
  )
}

export { Badge, badgeVariants, type BadgeVariant }
