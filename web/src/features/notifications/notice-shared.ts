import { useQuery } from '@tanstack/react-query'
import { cn } from 'cn'
import { useEffect, useMemo, useState } from 'react'
import { applicationsQuery, type PortalApplication } from '@/lib/queries'

export type AppsByName = { pending: boolean; get: (name: string) => PortalApplication | undefined }

/** A notice knows its app only by name; the launcher's list has the logo and the address. */
export function useAppsByName(): AppsByName {
  const { data, isPending } = useQuery({ ...applicationsQuery, staleTime: 60_000 })
  return useMemo(() => {
    const byName = new Map((data ?? []).map((application) => [application.name, application]))
    return { pending: isPending, get: (name) => byName.get(name) }
  }, [data, isPending])
}

/** The time now, renewed often enough for "12분 전" to stay true. */
export function useNow(): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])
  return now
}

/** Unread is a heavier, darker sentence and a small dot after the time; a read one steps back. */
export const titleClass = (unread: boolean) => cn('text-sm leading-5 text-pretty break-words', unread ? 'font-medium text-ink' : 'text-ink-2')
export const DETAIL = 'text-[13px] leading-[1.45] text-pretty break-words text-ink-3'
