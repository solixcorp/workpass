import * as React from "react"
import { cn } from "cn"
import { RadioGroup as RadioGroupPrimitive } from "radix-ui"

/** Choices 12px apart, as in Noon's RadioGroup. */
function RadioGroup({ className, ...props }: React.ComponentProps<typeof RadioGroupPrimitive.Root>) {
  return <RadioGroupPrimitive.Root data-slot="radio-group" className={cn("grid w-full gap-3", className)} {...props} />
}

/**
 * Noon's radio: an 18px hairline ring that, when chosen, closes in to a thick ink band around a small
 * open centre (one inset shadow growing), and gives a little while pressed.
 */
function RadioGroupItem({ className, ...props }: React.ComponentProps<typeof RadioGroupPrimitive.Item>) {
  return (
    <RadioGroupPrimitive.Item
      data-slot="radio-group-item"
      className={cn(
        "group/radio-group-item peer relative flex aspect-square size-[18px] shrink-0 rounded-full shadow-[inset_0_0_0_1.5px_var(--border-strong)] transition-[box-shadow,transform] duration-(--dur) ease-noon-out outline-none after:absolute after:-inset-x-3 after:-inset-y-2 hover:not-data-checked:not-disabled:shadow-[inset_0_0_0_1.5px_var(--text-3)] active:not-disabled:scale-90 focus-visible:shadow-[inset_0_0_0_1.5px_var(--border-strong),var(--focus-ring)] group-has-[:focus-visible]/field-label:not-data-checked:shadow-[inset_0_0_0_1.5px_var(--border-strong)] disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:shadow-[inset_0_0_0_1.5px_var(--danger)] data-checked:shadow-[inset_0_0_0_5.5px_var(--primary)] data-checked:focus-visible:shadow-[inset_0_0_0_5.5px_var(--primary),var(--focus-ring)] group-has-[:focus-visible]/field-label:data-checked:shadow-[inset_0_0_0_5.5px_var(--primary)] motion-reduce:transition-none",
        className
      )}
      {...props}
    >
      <RadioGroupPrimitive.Indicator data-slot="radio-group-indicator" className="sr-only" />
    </RadioGroupPrimitive.Item>
  )
}

export { RadioGroup, RadioGroupItem }
