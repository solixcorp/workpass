import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { ApiError } from '@/lib/api'
import { approvalPlace, thisBrowser } from '@/lib/approval-place'
import type { OpenPath } from '@/lib/open-in-browser'
import { pushDevicesQuery } from '@/lib/push-device'
import type { Here } from './where-to-approve'

/** Whether this browser approves the requests on this page, or where it sends the person instead. */
export function useApprovalHere(path: OpenPath): Here {
  const devices = useQuery(pushDevicesQuery)
  const [browser] = useState(() => thisBrowser())
  if (devices.data) return approvalPlace({ here: browser, devices: devices.data.devices, held: devices.data.held, origin: location.origin, path })
  // A session still owing its second factor is told no device names.
  if (devices.error instanceof ApiError && devices.error.status === 403) return { state: 'owed' }
  if (devices.isError) return { state: 'unknown', retry: () => void devices.refetch() }
  return { state: 'checking' }
}
