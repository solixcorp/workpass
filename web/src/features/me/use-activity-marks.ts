import { useQuery } from '@tanstack/react-query'
import { securityStateQuery, type MyActivity } from '@/lib/me'
import { activityMarks, newDevices, type ActivityEvent } from './activity'

export function useActivityMarks(activity: MyActivity | undefined) {
  const state = useQuery(securityStateQuery)
  const known = { fresh: newDevices(activity?.logins ?? []), confirmed: new Set(state.data?.confirmedActivity) }
  return (event: ActivityEvent) => activityMarks(event, known)
}
