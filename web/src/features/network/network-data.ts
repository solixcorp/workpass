import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import type { AddressReport, AddressSummary } from './types'

/** Every query here starts with this, so a refresh of one address refreshes its summary too. */
export const NETWORK_KEY = ['admin', 'network'] as const

export const addressPath = (ip: string) => `/api/admin/network/${encodeURIComponent(ip)}`

// --- Summaries: the addresses shown at the same moment go to the server in one request. ---

const SUMMARY_LIMIT = 100
type Waiting = { resolve: (summary: AddressSummary | null) => void; reject: (error: unknown) => void }
let queue = new Map<string, Waiting[]>()
let timer: ReturnType<typeof setTimeout> | null = null

async function flush() {
  timer = null
  const batch = queue
  queue = new Map()
  const addresses = [...batch.keys()]
  for (let start = 0; start < addresses.length; start += SUMMARY_LIMIT) {
    const chunk = addresses.slice(start, start + SUMMARY_LIMIT)
    try {
      const { summaries } = await apiFetch<{ summaries: Record<string, AddressSummary> }>(
        `/api/admin/network/summaries?${chunk.map((ip) => `ip=${encodeURIComponent(ip)}`).join('&')}`,
      )
      for (const ip of chunk) for (const waiting of batch.get(ip) ?? []) waiting.resolve(summaries[ip] ?? null)
    } catch (error) {
      for (const ip of chunk) for (const waiting of batch.get(ip) ?? []) waiting.reject(error)
    }
  }
}

/** One address's summary, asked for together with every other one asked for in the same tick. */
export function loadSummary(ip: string): Promise<AddressSummary | null> {
  return new Promise((resolve, reject) => {
    queue.set(ip, [...(queue.get(ip) ?? []), { resolve, reject }])
    timer ??= setTimeout(() => void flush(), 0)
  })
}

/** Only our own records: rendering a list never makes the server ask the outside service. */
export function useAddressSummary(ip: string, enabled: boolean) {
  return useQuery({
    queryKey: [...NETWORK_KEY, 'summary', ip],
    queryFn: () => loadSummary(ip),
    enabled,
    staleTime: 5 * 60_000,
    retry: false,
  })
}

// --- One address in full. Opening it asks the outside service only for what is missing or old. ---

/** While the server says it is still asking, look again a few times. */
const POLLS = 8

export function useAddressReport(ip: string, enabled = true) {
  return useQuery({
    queryKey: [...NETWORK_KEY, 'address', ip],
    queryFn: () => apiFetch<AddressReport>(addressPath(ip)),
    enabled,
    staleTime: 60_000,
    retry: false,
    refetchInterval: (query) => (query.state.data?.checking.length && query.state.dataUpdateCount < POLLS ? 1500 : false),
  })
}

export function useAddressActions(ip: string) {
  const queryClient = useQueryClient()
  const done = (report: AddressReport) => {
    queryClient.setQueryData([...NETWORK_KEY, 'address', ip], report)
    void queryClient.invalidateQueries({ queryKey: [...NETWORK_KEY, 'summary', ip] })
  }
  const refresh = useMutation({ mutationFn: () => apiFetch<AddressReport>(`${addressPath(ip)}/refresh`, { method: 'POST' }), onSuccess: done })
  const ping = useMutation({ mutationFn: () => apiFetch<AddressReport>(`${addressPath(ip)}/ping`, { method: 'POST' }), onSuccess: done })
  return { refresh, ping }
}
