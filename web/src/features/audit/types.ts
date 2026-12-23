export type Person = { name: string; email: string } | null

export type AuditEvent = {
  id: string
  occurred_at: string
  actor_user_id: string | null
  target_user_id: string | null
  actor: Person
  target: Person
  event_type: string
  outcome: 'started' | 'success' | 'failure'
  request_path: string
  client_ip: string | null
  /** Where the address is, as the edge saw it when the event happened; null for older events. */
  client_geo?: { country: string | null; region: string | null; city: string | null; asn: string | null } | null
  event_context: string | null
  /** Shared by every event of one request; null for older events. */
  traceId?: string | null
}

export type AuditPage = { events: AuditEvent[]; page?: number; total?: number; limit: number; nextCursor: string | null }

export type QueryField = { name: string; aliases: string[]; description: string; operators: string[]; examples: string[] }
export type QueryHelp = { fields: QueryField[]; examples: Array<{ title: string; query: string }> }

/** A short, readable place for an address: "서울, KR". */
export function placeOf(geo: AuditEvent['client_geo']): string | null {
  if (!geo) return null
  return [geo.city, geo.region && geo.region !== geo.city ? geo.region : null, geo.country].filter(Boolean).join(', ') || null
}

/** Everyone who did something or had something done to them in these events, by name; those deleted since have no name to pick. */
export function peopleOf(events: readonly AuditEvent[]): Array<{ id: string; name: string; email: string }> {
  const people = new Map<string, { id: string; name: string; email: string }>()
  for (const event of events) {
    if (event.actor_user_id && event.actor) people.set(event.actor_user_id, { id: event.actor_user_id, ...event.actor })
    if (event.target_user_id && event.target) people.set(event.target_user_id, { id: event.target_user_id, ...event.target })
  }
  return [...people.values()].sort((a, b) => a.name.localeCompare(b.name, 'ko'))
}

export const PEOPLE_LIMIT = 8

/** The people whose name or address holds the text. */
export const matchPeople = (people: ReadonlyArray<{ id: string; name: string; email: string }>, text: string) => {
  const wanted = text.toLowerCase()
  return people.filter((person) => person.name.toLowerCase().includes(wanted) || person.email.toLowerCase().includes(wanted)).slice(0, PEOPLE_LIMIT)
}
