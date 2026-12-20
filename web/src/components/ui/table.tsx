import * as React from "react"
import { cn } from "cn"
import {
  Table as NoonTable,
  TableCell as NoonTableCell,
  TableHead as NoonTableHead,
  TableRow as NoonTableRow,
  TableWrap,
} from "noon-ui"

/**
 * Noon's data table: 13px, hairlines between rows and above and below the table, 12px muted
 * headers, a faint tint under the row the pointer is on. Scrolls sideways when it is wider than its column.
 */
function Table({ className, ...props }: React.ComponentProps<"table">) {
  return (
    <TableWrap data-slot="table-container" className="relative">
      <NoonTable data-slot="table" className={className} {...props} />
    </TableWrap>
  )
}

function TableHeader({ className, ...props }: React.ComponentProps<"thead">) {
  return <thead data-slot="table-header" className={className} {...props} />
}

function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return <tbody data-slot="table-body" className={className} {...props} />
}

function TableFooter({ className, ...props }: React.ComponentProps<"tfoot">) {
  return <tfoot data-slot="table-footer" className={cn("border-t font-medium", className)} {...props} />
}

function TableRow({ className, ...props }: React.ComponentProps<"tr">) {
  return (
    <NoonTableRow
      data-slot="table-row"
      className={cn("has-aria-expanded:bg-tint data-[state=selected]:bg-surface-2", className)}
      {...props}
    />
  )
}

function TableHead({ className, ...props }: React.ComponentProps<"th">) {
  return <NoonTableHead data-slot="table-head" className={cn("[&:has([role=checkbox])]:pr-0", className)} {...props} />
}

function TableCell({ className, ...props }: React.ComponentProps<"td">) {
  return (
    <NoonTableCell
      data-slot="table-cell"
      className={cn("whitespace-nowrap [&:has([role=checkbox])]:pr-0", className)}
      {...props}
    />
  )
}

function TableCaption({ className, ...props }: React.ComponentProps<"caption">) {
  return <caption data-slot="table-caption" className={cn("mt-3 text-xs text-ink-3", className)} {...props} />
}

export { Table, TableHeader, TableBody, TableFooter, TableHead, TableRow, TableCell, TableCaption }
