import * as React from "react"
import { cn } from "cn"
import { buttonClass, type ButtonSize as NoonSize, type ButtonVariant as NoonVariant } from "noon-ui"
import { Slot } from "radix-ui"

/**
 * Noon's pill button under shadcn's names.
 *   default → primary (the one main action) · outline · secondary · ghost · link
 *   destructive → danger (solid red: the confirm in a "삭제할까요?" dialog)
 *   destructive-ghost → dangerGhost (red text, for a remove action inside a row or list)
 * Sizes are Noon's control heights: xs 24 · sm 30 · default 36 · lg 40; icon-* are round and square.
 */
type ButtonVariant = "default" | "outline" | "secondary" | "ghost" | "destructive" | "destructive-ghost" | "link"
type ButtonSize = "default" | "xs" | "sm" | "lg" | "icon" | "icon-xs" | "icon-sm" | "icon-lg"

const VARIANTS: Record<ButtonVariant, NoonVariant> = {
  default: "primary",
  outline: "outline",
  secondary: "secondary",
  ghost: "ghost",
  destructive: "danger",
  "destructive-ghost": "dangerGhost",
  link: "link",
}

const SIZES: Record<ButtonSize, { size: NoonSize; icon: boolean }> = {
  default: { size: "md", icon: false },
  xs: { size: "xs", icon: false },
  sm: { size: "sm", icon: false },
  lg: { size: "lg", icon: false },
  icon: { size: "md", icon: true },
  "icon-xs": { size: "xs", icon: true },
  "icon-sm": { size: "sm", icon: true },
  "icon-lg": { size: "lg", icon: true },
}

/** Lucide icons inside take 16px (14px in xs/sm) unless they set a size; they never catch the press. */
const ICONS = "[&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4"
const SMALL_ICONS = "[&_svg:not([class*='size-'])]:size-3.5"

function buttonVariants({
  variant = "default",
  size = "default",
  className,
}: { variant?: ButtonVariant | null; size?: ButtonSize | null; className?: string } = {}) {
  const look = SIZES[size ?? "default"]
  return cn(
    buttonClass({ variant: VARIANTS[variant ?? "default"], size: look.size, icon: look.icon }),
    ICONS,
    (look.size === "xs" || look.size === "sm") && SMALL_ICONS,
    "aria-invalid:border-danger",
    className
  )
}

function Button({
  className,
  variant = "default",
  size = "default",
  asChild = false,
  type,
  ...props
}: React.ComponentProps<"button"> & {
  variant?: ButtonVariant | null
  size?: ButtonSize | null
  asChild?: boolean
}) {
  const Comp = asChild ? Slot.Root : "button"

  return (
    <Comp
      data-slot="button"
      data-variant={variant}
      data-size={size}
      // A plain <button> defaults to type="submit"; keep that (forms here rely on it), but never on a Slot.
      type={asChild ? undefined : type}
      className={buttonVariants({ variant, size, className })}
      {...props}
    />
  )
}

export { Button, buttonVariants, type ButtonSize, type ButtonVariant }
