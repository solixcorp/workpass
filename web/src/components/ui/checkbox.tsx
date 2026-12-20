"use client"

import * as React from "react"
import { cn } from "cn"
import { Checkbox as CheckboxPrimitive } from "radix-ui"
import { CheckIcon, MinusIcon } from "lucide-react"

/**
 * A form checkbox in Noon's marks: 18px like Noon's radio, a 1.5px ring that darkens under the pointer,
 * filled with the primary ink when ticked. (Noon's round Checkbox is for tasks, not forms.)
 */
function Checkbox({ className, ...props }: React.ComponentProps<typeof CheckboxPrimitive.Root>) {
  return (
    <CheckboxPrimitive.Root
      data-slot="checkbox"
      className={cn(
        "peer relative flex size-[18px] shrink-0 items-center justify-center rounded-[5px] border-[1.5px] border-border-strong bg-transparent text-on-primary transition-[background-color,border-color,box-shadow,transform] duration-(--dur-fast) ease-noon outline-none after:absolute after:-inset-x-3 after:-inset-y-2 hover:not-data-checked:not-disabled:border-ink-3 active:not-disabled:scale-[0.94] focus-visible:shadow-(--focus-ring) group-has-[:focus-visible]/field-label:shadow-none group-has-disabled/field:opacity-50 disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-danger data-checked:border-primary data-checked:bg-primary data-[state=indeterminate]:border-primary data-[state=indeterminate]:bg-primary",
        className
      )}
      {...props}
    >
      <CheckboxPrimitive.Indicator
        data-slot="checkbox-indicator"
        className="grid place-content-center text-current [&>svg]:size-3.5 [&>svg]:stroke-[3]"
      >
        {props.checked === "indeterminate" ? <MinusIcon /> : <CheckIcon />}
      </CheckboxPrimitive.Indicator>
    </CheckboxPrimitive.Root>
  )
}

export { Checkbox }
