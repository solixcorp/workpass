import { useQuery } from '@tanstack/react-query'
import { securityStateQuery } from '@/lib/me'
import { activityMarks, type ActivityEvent } from './activity'

export function useActivityMarks() {
  const confirmed = new Set(useQuery(securityStateQuery).data?.confirmedActivity)
  return (event: ActivityEvent) => activityMarks(event, confirmed)
}
