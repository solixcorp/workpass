import { cn } from "cn"

/**
 * The grab handle at the top of a bottom sheet on a phone (src/lib/sheet-drag.ts): a short bar, and a strip as
 * wide as the sheet to put a finger on. `scrolls` is for a dialog that scrolls as a whole, where the handle stays
 * at the top while the rest scrolls; it takes no room.
 */
export function SheetHandle({ scrolls = false, className }: { scrolls?: boolean; className?: string }) {
  return (
    <div
      aria-hidden
      data-sheet-handle=""
      className={cn(
        scrolls ? "sticky -top-5 z-20 -order-2 -mt-5 mb-1 h-0" : "absolute inset-x-0 top-0 z-20 h-0",
        "sm:hidden",
        className
      )}
    >
      <div className="absolute inset-x-0 top-0 flex h-5 touch-none justify-center pt-2">
        <span className="h-1 w-9 rounded-full bg-border-strong" />
      </div>
    </div>
  )
}
