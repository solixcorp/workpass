import * as React from "react"
import { cn } from "cn"
import { Switch as SwitchPrimitive } from "radix-ui"

/** Noon's switch: 34×20, monochrome (the primary ink when on), the knob slides and stops. */
function Switch({
  className,
  size = "default",
  ...props
}: React.ComponentProps<typeof SwitchPrimitive.Root> & {
  size?: "sm" | "default"
}) {
  return (
    <SwitchPrimitive.Root
      data-slot="switch"
      data-size={size}
      className={cn(
        "peer group/switch relative inline-flex shrink-0 items-center rounded-full border border-transparent transition-colors duration-(--dur-fast) ease-noon outline-none after:absolute after:-inset-x-3 after:-inset-y-2 focus-visible:border-(--ring-color) focus-visible:shadow-(--ring) group-has-[:focus-visible]/field-label:border-transparent group-has-[:focus-visible]/field-label:shadow-none aria-invalid:border-danger data-[size=default]:h-5 data-[size=default]:w-[34px] data-[size=sm]:h-4 data-[size=sm]:w-[26px] data-checked:bg-primary data-unchecked:bg-border-strong data-disabled:cursor-not-allowed data-disabled:opacity-50",
        className
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        data-slot="switch-thumb"
        className="pointer-events-none block translate-x-px rounded-full bg-background shadow-[0_1px_2px_rgba(0,0,0,0.18)] transition-transform duration-(--dur) ease-noon group-data-[size=default]/switch:size-4 group-data-[size=sm]/switch:size-3 data-checked:bg-on-primary group-data-[size=default]/switch:data-checked:translate-x-[15px] group-data-[size=sm]/switch:data-checked:translate-x-[11px] dark:data-unchecked:bg-ink"
      />
    </SwitchPrimitive.Root>
  )
}

export { Switch }
