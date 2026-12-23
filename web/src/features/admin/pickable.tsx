import type { ReactNode } from 'react'
import { PickAllHead, PickRow } from '@/components/pick'
import { TableRow } from '@/components/ui/table'

/** A list row with a checkbox only where the signed-in role can do something with what it picks. */
export function ListRow({ pickable, id, label, children }: { pickable: boolean; id: string; label: string; children: ReactNode }) {
  return pickable ? <PickRow id={id} label={label}>{children}</PickRow> : <TableRow>{children}</TableRow>
}

export function ListPickHead({ pickable, ids, label }: { pickable: boolean; ids: readonly string[]; label: string }) {
  return pickable ? <PickAllHead ids={ids} label={label} /> : null
}
