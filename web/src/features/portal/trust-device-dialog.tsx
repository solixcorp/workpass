import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, useSyncExternalStore } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FieldError } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { profileAsking, subscribeProfileAsking } from '@/features/me/profile-asking'
import { pairingDismissed, pairingShowing, subscribePairing } from '@/features/security/pairing/showing'
import { apiFetch } from '@/lib/api'
import { thisBrowser } from '@/lib/approval-place'
import { pairingApi } from '@/lib/pairing/api'
import { isTerminal } from '@/lib/pairing/state'
import { sessionQuery, stepUpQuery } from '@/lib/queries'
import { SESSION_TRUST_PATH, type SessionTrust, type SessionTrustAccepted } from '../../../../src/security/session-trust-contract'
import { askedAlready, markAsked, trustProblem, trustRule, trustSaid } from './session-trust'

/**
 * Right after a new sign-in, on the page of apps: asks once whether to trust this device, which keeps the sign-in
 * longer. It never holds the page back, and says nothing when the server cannot be asked.
 */
export function TrustThisDevice() {
  const queryClient = useQueryClient()
  const { data: session } = useQuery(sessionQuery)
  const sessionId = session?.session.id
  const [answered, setAnswered] = useState<string | null>(null)
  const [problem, setProblem] = useState<ReturnType<typeof trustProblem> | null>(null)
  const settled = !sessionId || answered === sessionId || askedAlready(sessionId)

  const { data: stepUp } = useQuery({ ...stepUpQuery, enabled: !settled })
  const proved = stepUp?.required === false
  const { data: trust } = useQuery({
    queryKey: ['security', 'session-trust', sessionId],
    queryFn: ({ signal }) => apiFetch<SessionTrust>(SESSION_TRUST_PATH, { signal, cache: 'no-store' }),
    // Asked only once nothing is left to prove: the answer is kept, so an early "no offer" would stay.
    enabled: !settled && proved,
    retry: false,
    staleTime: Infinity,
  })

  // On the installed app a pairing that waits for this phone comes first: the app goes to it by itself.
  const [app] = useState(() => {
    const here = thisBrowser()
    return here.kind !== 'computer' && here.standalone
  })
  const pairing = useSyncExternalStore(subscribePairing, pairingShowing)
  const waiting = useQuery({
    queryKey: ['security', 'session-trust', 'pairing', sessionId],
    queryFn: ({ signal }) => pairingApi.current(signal),
    enabled: app && trust?.offer === true && !settled,
    retry: false,
    staleTime: Infinity,
  })
  const pairingFirst = pairing || (app && trust?.offer === true && (waiting.isPending || (waiting.data != null && !isTerminal(waiting.data) && !pairingDismissed(waiting.data.id))))

  // One question at a time: what the organization asks for on the profile is answered first.
  const profile = useSyncExternalStore(subscribeProfileAsking, profileAsking)

  function done() {
    if (!sessionId) return
    markAsked(sessionId)
    setAnswered(sessionId)
  }

  const accept = useMutation({
    mutationFn: () => apiFetch<SessionTrustAccepted>(SESSION_TRUST_PATH, { method: 'POST', body: JSON.stringify({ trust: true }) }),
    onSuccess: ({ trustedIdleDays, trustedDays }) => {
      toast.success(trustSaid(trustedIdleDays, trustedDays))
      done()
      void queryClient.invalidateQueries({ queryKey: ['security'], predicate: ({ queryKey }) => queryKey[1] !== 'session-trust' })
    },
    onError: (cause) => setProblem(trustProblem(cause)),
  })

  if (!trust?.offer || settled || pairingFirst || profile) return null
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !accept.isPending) done()
      }}
    >
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>이 기기를 신뢰할까요?</DialogTitle>
          <DialogDescription>
            신뢰하면 쓰는 동안은 로그인이 이어져요. {trustRule(trust.trustedIdleDays, trust.trustedDays)} 나만 쓰는 기기에서만 눌러 주세요.
          </DialogDescription>
        </DialogHeader>
        {problem ? <FieldError>{problem.text}</FieldError> : null}
        <DialogFooter>
          {problem?.final ? (
            <Button type="button" onClick={done}>
              확인
            </Button>
          ) : (
            <>
              <Button type="button" variant="outline" disabled={accept.isPending} onClick={done}>
                아니요
              </Button>
              <Button
                type="button"
                disabled={accept.isPending}
                onClick={() => {
                  setProblem(null)
                  accept.mutate()
                }}
              >
                {accept.isPending ? <Spinner data-icon="inline-start" /> : null}
                신뢰하기
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
