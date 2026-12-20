import * as React from "react"
import { cn } from "cn"
import { Tab, TabList, TabPanel, Tabs as NoonTabs } from "noon-ui"

/**
 * Noon's Tabs under shadcn's names: the row is a segmented control whose white thumb slides to the
 * chosen tab; ← → Home End move between tabs and Tab goes into the panel; a panel the user switched
 * to fades in and rises 4px. Hidden panels render nothing (`forceMount` keeps them, hidden).
 */
function Tabs({
  className,
  activationMode,
  ...props
}: React.ComponentProps<typeof NoonTabs> & { activationMode?: "automatic" | "manual" }) {
  return (
    <NoonTabs
      data-slot="tabs"
      activation={activationMode === "manual" ? "manual" : "auto"}
      className={cn("flex min-w-0 flex-col gap-2", className)}
      {...props}
    />
  )
}

/**
 * The row of tabs. `full` shares the width equally, `size="sm"` is 30px tall. `variant` is accepted
 * for older call sites; Noon has the one look.
 */
function TabsList({
  className,
  variant: _variant,
  full,
  ...props
}: React.ComponentProps<typeof TabList> & { variant?: "default" | "line" }) {
  return (
    <TabList
      data-slot="tabs-list"
      full={full}
      className={cn(full ? "w-full" : "w-fit max-w-full self-start", className)}
      {...props}
    />
  )
}

function TabsTrigger({ className, ...props }: React.ComponentProps<typeof Tab>) {
  return (
    <Tab
      data-slot="tabs-trigger"
      className={cn(
        "[&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-3.5",
        className
      )}
      {...props}
    />
  )
}

function TabsContent({
  className,
  forceMount,
  ...props
}: React.ComponentProps<typeof TabPanel> & { forceMount?: boolean }) {
  return (
    <TabPanel
      data-slot="tabs-content"
      keepMounted={forceMount}
      className={cn("min-w-0 flex-1 text-sm", className)}
      {...props}
    />
  )
}

export { Tabs, TabsList, TabsTrigger, TabsContent }
