import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { runBulk } from '@/components/selection-bar'
import { ApiError, apiFetch } from '@/lib/api'
import { opaqueConfirmPassword } from '@/lib/opaque'
import { passwordWaitText } from '@/lib/password-wait'
import { devicesQuery, trustedDevicesQuery } from './lists'

class RevokeFailure extends Error {}

/** Which trust to take back: some devices by id, or every one (`ids: null`). `names` lists them for a bulk revoke. */
export type RevokeTarget = { ids: string[] | null; label: string; names?: string[] }

/**
 * Takes back trust after the account password. For several devices the first request checks the
 * password on its own, so a mistyped one is turned down once rather than once per device.
 */
export function RevokeDialog({
  target,
  onClose,
  onRevoked,
}: {
  target: RevokeTarget | null
  onClose: () => void
  /** The ids whose trust was taken back (null: every device). */
  onRevoked?: (ids: string[] | null) => void
}) {
  const queryClient = useQueryClient()
  const [password, setPassword] = useState('')
  const [failure, setFailure] = useState<string | null>(null)

  const revoke = useMutation({
    mutationFn: async (): Promise<{ bulk: boolean; done: string[] | null }> => {
      const ids = target?.ids ?? null
      // The password is proved over OPAQUE first, so it never reaches the server; the proof is
      // bound to this session for a few minutes and covers every request below. Only an account
      // with no OPAQUE record yet still sends it, for the server's legacy check.
      const proof = await opaqueConfirmPassword(password)
      if (proof === 'invalid') throw new RevokeFailure('비밀번호가 올바르지 않아요.')
      if (proof === 'rate_limited') throw new RevokeFailure(passwordWaitText())
      if (proof === 'unavailable') throw new RevokeFailure('비밀번호를 확인하지 못했어요. 잠시 후 다시 시도하세요.')
      const body = JSON.stringify(proof === 'no_password' ? { password } : {})
      const send = (id: string | null) =>
        apiFetch(`/api/security/trusted-devices${id ? `/${id}` : ''}`, { method: 'DELETE', body })
      if (ids === null) {
        await send(null)
        return { bulk: false, done: null }
      }
      const [first, ...rest] = ids
      if (first === undefined) return { bulk: false, done: [] }
      await send(first)
      if (!rest.length) return { bulk: false, done: [first] }
      const run = await runBulk(rest, send, {
        done: (n) => `기기 ${n + 1}대의 신뢰를 해제했어요.`,
        partial: (done, failed) => `기기 ${done + 1}대는 해제했지만 ${failed}대는 해제하지 못했어요.`,
        failed: `기기 1대만 해제하고 ${rest.length}대는 해제하지 못했어요.`,
      })
      return { bulk: true, done: [first, ...run.done] }
    },
    onSuccess: async ({ bulk, done }) => {
      if (!bulk) toast.success('신뢰를 해제했어요.')
      setPassword('')
      setFailure(null)
      onRevoked?.(done)
      onClose()
      // The devices say which of them are trusted, too.
      await Promise.all([queryClient.invalidateQueries({ queryKey: trustedDevicesQuery.queryKey }), queryClient.invalidateQueries({ queryKey: devicesQuery.queryKey })])
    },
    onError: (cause: unknown) => {
      if (cause instanceof RevokeFailure) {
        setFailure(cause.message)
      } else if (cause instanceof ApiError && cause.status === 409) {
        setFailure('이 계정은 비밀번호 확인을 쓸 수 없어요. 관리자에게 신뢰한 기기 해제를 요청하세요.')
      } else if (cause instanceof ApiError && (cause.status === 400 || cause.status === 401 || cause.status === 403)) {
        setFailure('비밀번호가 올바르지 않아요.')
      } else {
        setFailure('해제하지 못했어요.')
      }
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    revoke.mutate()
  }

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && !revoke.isPending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{target?.label} 신뢰 해제</DialogTitle>
          <DialogDescription>
            {target?.names
              ? '해제하면 다음 로그인부터 고른 기기에서도 추가 인증을 해요. 계정 비밀번호로 한 번만 확인해요.'
              : '해제하면 다음 로그인부터 추가 인증을 해요. 계정 비밀번호로 확인해요.'}
          </DialogDescription>
        </DialogHeader>
        {target?.names ? (
          <ul className="flex flex-col gap-0.5 rounded-md border bg-tint px-3.5 py-3 text-[13px]">
            {target.names.slice(0, 5).map((name, index) => (
              <li key={index} className="wrap-anywhere">
                {name}
              </li>
            ))}
            {target.names.length > 5 ? <li className="text-ink-3">외 {target.names.length - 5}대</li> : null}
          </ul>
        ) : null}
        <form id="revoke-device" onSubmit={submit} noValidate>
          <FieldGroup>
            <Field data-invalid={failure ? true : undefined}>
              <FieldLabel htmlFor="revoke-password">계정 비밀번호</FieldLabel>
              <Input
                id="revoke-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
              {failure ? <FieldError>{failure}</FieldError> : null}
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={revoke.isPending}>
            취소
          </Button>
          <Button type="submit" form="revoke-device" disabled={revoke.isPending || !password}>
            {revoke.isPending ? <Spinner data-icon="inline-start" /> : null}
            해제
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
