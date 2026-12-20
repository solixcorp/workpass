"use client"

import * as React from "react"
import { cn } from "cn"
import { Tooltip as TooltipPrimitive } from "radix-ui"

function TooltipProvider({
  delayDuration = 180,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Provider>) {
  return (
    <TooltipPrimitive.Provider
      data-slot="tooltip-provider"
      delayDuration={delayDuration}
      {...props}
    />
  )
}

function Tooltip({
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Root>) {
  return <TooltipPrimitive.Root data-slot="tooltip" {...props} />
}

function TooltipTrigger({
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Trigger>) {
  return <TooltipPrimitive.Trigger data-slot="tooltip-trigger" {...props} />
}

function TooltipContent({
  className,
  sideOffset = 6,
  children,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Content>) {
  return (
    <TooltipPrimitive.Portal>
      <TooltipPrimitive.Content
        data-slot="tooltip-content"
        sideOffset={sideOffset}
        className={cn(
          // Noon's tip: the primary ink, 12px/500, 10px radius, no arrow; it fades in and nothing else moves
          "z-50 inline-flex w-fit max-w-[280px] items-center gap-2 rounded-md bg-primary px-2.5 py-1.5 text-xs leading-[1.25] font-medium text-on-primary shadow-(--shadow-md) data-[state=delayed-open]:animate-in data-[state=delayed-open]:fade-in-0 data-[state=delayed-open]:duration-(--dur-fast) data-open:animate-in data-open:fade-in-0 data-open:duration-(--dur-fast) data-closed:animate-out data-closed:fade-out-0 data-closed:duration-(--dur-fast) [&_kbd]:h-[18px] [&_kbd]:min-w-[18px] [&_kbd]:border-transparent [&_kbd]:bg-[color-mix(in_srgb,var(--on-primary)_14%,transparent)] [&_kbd]:px-1 [&_kbd]:text-inherit",
          className
        )}
        {...props}
      >
        {children}
      </TooltipPrimitive.Content>
    </TooltipPrimitive.Portal>
  )
}

export { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger }
