/*
 * Noon's floating surfaces as Tailwind class strings, for the Radix-based parts (dialogs, menus,
 * selects, popovers) that cannot render Noon's own components. Values come from Noon's tokens:
 * packages/ui/src/components/{Modal,Popover,Menu}/*.module.css draw the same things.
 */

/**
 * Dialog box: 20px radius, the deepest float shadow, 24px padding, opening 12vh from the top with a
 * short rise (no zoom). On phones it is a bottom sheet at full width.
 */
export const DIALOG_SURFACE =
  "fixed top-[12vh] left-1/2 z-50 grid max-h-[80vh] w-full max-w-[calc(100%-2rem)] -translate-x-1/2 gap-4 overflow-y-auto rounded-xl bg-popover p-6 text-sm text-popover-foreground shadow-(--shadow-xl) outline-none sm:max-w-[560px] data-open:animate-in data-open:fade-in-0 data-open:slide-in-from-bottom-2 data-open:duration-(--dur-mid) data-open:ease-noon-out data-closed:animate-out data-closed:fade-out-0 data-closed:duration-(--dur-fast) max-sm:top-auto max-sm:bottom-0 max-sm:max-h-[90vh] max-sm:max-w-none! max-sm:rounded-b-none max-sm:p-5 max-sm:pb-[calc(1.25rem+env(safe-area-inset-bottom))] max-sm:data-open:slide-in-from-bottom-6"

/** The flat backdrop under a dialog or sheet: no blur (house rule). */
export const OVERLAY =
  "fixed inset-0 z-50 bg-overlay data-open:animate-in data-open:fade-in-0 data-open:duration-(--dur-fast) data-closed:animate-out data-closed:fade-out-0 data-closed:duration-(--dur-fast)"

/** Popover / menu panel: 16px radius, a float shadow with its own hairline, 6px inside, a 4px drop-in. */
export const POPOVER_SURFACE =
  "z-50 overflow-x-hidden overflow-y-auto rounded-lg bg-popover p-1.5 text-popover-foreground shadow-(--shadow-md) outline-none data-open:animate-in data-open:fade-in-0 data-open:duration-(--dur) data-open:ease-noon-out data-[side=bottom]:data-open:slide-in-from-top-1 data-[side=top]:data-open:slide-in-from-bottom-1 data-[side=left]:data-open:slide-in-from-right-1 data-[side=right]:data-open:slide-in-from-left-1 data-closed:animate-out data-closed:fade-out-0 data-closed:duration-(--dur-fast)"

/** Menu row: 36px, 10px radius, a faint fill under the pointer or keyboard, a stronger one while pressed. */
export const MENU_ITEM =
  "relative flex min-h-9 w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-left text-sm leading-[1.4] text-ink outline-hidden select-none transition-colors duration-(--dur-fast) ease-noon focus:bg-surface-2 data-highlighted:bg-surface-2 active:bg-surface-3 data-disabled:pointer-events-none data-disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg]:text-ink-2 [&_svg:not([class*='size-'])]:size-4"

/** Small muted heading inside a menu. */
export const MENU_LABEL = "truncate px-2.5 pt-2 pb-1 text-xs font-medium text-ink-3"

/** Hairline between menu groups, inset like the rows. */
export const MENU_SEPARATOR = "pointer-events-none mx-2.5 my-1.5 h-px bg-border"
