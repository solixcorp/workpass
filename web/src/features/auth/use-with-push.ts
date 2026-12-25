import { useQuery } from '@tanstack/react-query'
import { requestOffer, withPush } from '@/lib/push-challenge'
import { localDeviceIds } from '@/lib/push-device'
import type { StepUpUi } from '@/lib/step-up'

/**
 * The second-factor screen with the approval on a phone or tablet added, when the person has one. The server says
 * where the request would go and why it cannot be used now (this very phone, too many requests); the method then
 * stays, dimmed. A failed look-up leaves the screen as the server sent it. Nothing of it is kept: the next person
 * to sign in on this page must not see it.
 */
export function useWithPush(ui: StepUpUi): StepUpUi {
  const { data: offer = null } = useQuery({
    queryKey: ['push', 'offer'],
    queryFn: async ({ signal }) => requestOffer(await localDeviceIds(), signal),
    enabled: ui.push !== false,
    retry: false,
    gcTime: 0,
  })
  return withPush(ui, offer)
}
