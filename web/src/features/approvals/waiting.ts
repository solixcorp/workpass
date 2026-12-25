import { queryOptions, useQuery, type QueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { ApiError } from '@/lib/api'
import { thisBrowser } from '@/lib/approval-place'
import { localDeviceIds, pushDevicesQuery, pushRequestsQuery, type PushDevice, type PushRequest } from '@/lib/push-device'
import { stepUpQuery } from '@/lib/queries'
import { fetchPending, type CibaRequest } from './ciba'

/**
 * The one request waiting for this person's answer. The server keeps a single one per person, sign-ins and apps
 * together (src/mfa/one-request.ts): a new one ends the one before it.
 */
export type Waiting = { id: string; at: number } & ({ kind: 'sign-in'; request: PushRequest } | { kind: 'app'; request: CibaRequest })

export const appRequestsQuery = queryOptions({
  queryKey: ['ciba', 'pending'],
  queryFn: fetchPending,
  refetchInterval: 5_000,
  refetchOnWindowFocus: true,
  retry: false,
})

/** The newest of both lists. Two are only seen between the answers of the two requests that ask for them. */
export function newestOf(signIns: readonly PushRequest[], apps: readonly CibaRequest[]): Waiting | null {
  const all: Waiting[] = [
    ...signIns.map((request) => ({ kind: 'sign-in' as const, id: request.id, at: Date.parse(request.createdAt), request })),
    ...apps.map((request) => ({ kind: 'app' as const, id: request.id, at: request.createdAt, request })),
  ]
  return all.reduce<Waiting | null>((newest, item) => (newest && newest.at >= item.at ? newest : item), null)
}

/** `loaded`: both lists asked since this was mounted, so that an earlier visit's answer is not taken for now. */
export function useWaiting(enabled = true) {
  const signIns = useQuery({ ...pushRequestsQuery, enabled })
  const apps = useQuery({ ...appRequestsQuery, enabled })
  // Requests from apps are off on this server: there are none.
  const off = apps.error instanceof ApiError && apps.error.status === 404
  const loaded = signIns.isFetchedAfterMount && apps.isFetchedAfterMount
  return {
    waiting: loaded ? newestOf(signIns.data ?? [], apps.data?.requests ?? []) : null,
    loaded,
    failed: loaded && (signIns.isError || (apps.isError && !off)),
    fetching: signIns.isFetching || apps.isFetching,
    refetch: () => void Promise.all([signIns.refetch(), apps.refetch()]),
  }
}

/** Requests this page already went to by itself: someone who leaves one unanswered is not sent back to it. */
const opened = new Set<string>()
export const wasOpened = (id: string): boolean => opened.has(id)
export const noteOpened = (id: string): void => void opened.add(id)

/** Whether this browser approves: a phone or tablet that holds the key of one of this person's approval devices. */
const approvesHere = (devices: { here: PushDevice | null } | null | undefined): boolean => devices?.here != null && devices.here.usable !== false

/**
 * Whether WorkPass should open on the waiting request, asked once as it opens, before any page is drawn. Only a
 * browser that holds a key asks anything; a session still owing its second factor answers nothing yet.
 */
export async function waitsHere(client: QueryClient): Promise<boolean> {
  if (thisBrowser().kind === 'computer' || !(await localDeviceIds()).length) return false
  const [devices, stepUp, signIns, apps] = await Promise.all([
    client.fetchQuery({ ...pushDevicesQuery, retry: false }).catch(() => null),
    client.fetchQuery(stepUpQuery).catch(() => null),
    client.fetchQuery({ ...pushRequestsQuery, retry: false }).catch(() => []),
    client.fetchQuery(appRequestsQuery).catch(() => null),
  ])
  return approvesHere(devices) && stepUp?.required === false && newestOf(signIns, apps?.requests ?? []) !== null
}

/** The request waiting while WorkPass is open on an approval device; null anywhere else. */
export function useWaitingHere(): Waiting | null {
  const [phone] = useState(() => thisBrowser().kind !== 'computer')
  const { data: devices } = useQuery({ ...pushDevicesQuery, enabled: phone })
  const { data: stepUp } = useQuery(stepUpQuery)
  return useWaiting(phone && approvesHere(devices) && stepUp?.required === false).waiting
}
