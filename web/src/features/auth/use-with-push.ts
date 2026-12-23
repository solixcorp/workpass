import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { hasOtherDevice, withPush } from '@/lib/push-challenge'
import { localDeviceIds } from '@/lib/push-device'
import type { StepUpUi } from '@/lib/step-up'

/**
 * The second-factor screen with the approval on another device added, when the person has such a device. A
 * failed look-up leaves the screen as the server sent it. Nothing of it is kept: the next person to sign in
 * on this page must not see it.
 */
export function useWithPush(ui: StepUpUi): StepUpUi {
  const { data: available = false } = useQuery({
    queryKey: ['push', 'other-device'],
    queryFn: async ({ signal }) => {
      const [{ devices }, here] = await Promise.all([apiFetch<{ devices: Array<{ id: string }> }>('/api/mfa/push/devices', { signal }), localDeviceIds()])
      return hasOtherDevice(devices, here)
    },
    enabled: ui.push !== false,
    retry: false,
    gcTime: 0,
  })
  return withPush(ui, available)
}
