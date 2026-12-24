import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LaptopIcon, Trash2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { runBulk } from '@/components/selection-bar'
import { PickItem } from '@/components/pick'
import { ApiError, apiFetch } from '@/lib/api'
import { opaqueConfirmPassword } from '@/lib/opaque'
import { formatDateTime } from '@/lib/format'
import { devicePick, isActiveDevice, trustedDevicesQuery, TRUST_NOTE } from './lists'

/** Browsers the user chose to trust, with revocation (the server asks for the account password). */
export function TrustedDevicesSection() {
  const { data, isPending, error } = useQuery(trustedDevicesQuery)
  const [target, setTarget] = useState<RevokeTarget | null>(null)

  const active = (data?.devices ?? []).filter(isActiveDevice)

  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">신뢰한 기기</h2>
        {active.length > 1 ? (
          <Button variant="destructive-ghost" size="sm" onClick={() => setTarget({ ids: null, label: '모든 기기' })}>
            모두 해제
          </Button>
        ) : null}
      </div>
      <p className="text-[13px] text-ink-2">{TRUST_NOTE}</p>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>신뢰한 기기를 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-16 rounded-lg" />
      ) : active.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>신뢰한 기기가 없어요</EmptyTitle>
            <EmptyDescription>로그인할 때 이 브라우저를 신뢰하거나, 위의 로그인된 기기에서 ‘신뢰하기’를 누르면 여기에 나와요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <ItemGroup data-pick-scope="trusted-devices" className="gap-2">
          {active.map((device) => (
            <PickItem key={device.id} id={devicePick(device.id)} label={device.label || '이름 없는 기기'} variant="outline">
              <ItemMedia variant="icon">
                <LaptopIcon />
              </ItemMedia>
              <ItemContent>
                <ItemTitle>{device.label || '이름 없는 기기'}</ItemTitle>
                <ItemDescription>
                  마지막 사용 {formatDateTime(device.last_seen_at)} · {formatDateTime(device.expires_at)}까지
                </ItemDescription>
              </ItemContent>
              <ItemActions>
                <Button
                  variant="destructive-ghost"
                  size="icon-sm"
                  aria-label={`${device.label || '기기'} 신뢰 해제`}
                  onClick={() => setTarget({ ids: [device.id], label: device.label || '이 기기' })}
                >
                  <Trash2Icon />
                </Button>
              </ItemActions>
            </PickItem>
          ))}
        </ItemGroup>
      )}
      <RevokeDialog target={target} onClose={() => setTarget(null)} />
    </section>
  )
}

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
      if (proof === 'rate_limited') throw new RevokeFailure('시도가 너무 많아요. 잠시 후 다시 시도하세요.')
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
        done: (n) => `기기 ${n + 1}개의 신뢰를 해제했어요.`,
        partial: (done, failed) => `기기 ${done + 1}개는 해제했지만 ${failed}개는 해제하지 못했어요.`,
        failed: `기기 1개만 해제하고 ${rest.length}개는 해제하지 못했어요.`,
      })
      return { bulk: true, done: [first, ...run.done] }
    },
    onSuccess: async ({ bulk, done }) => {
      if (!bulk) toast.success('신뢰를 해제했어요.')
      setPassword('')
      setFailure(null)
      onRevoked?.(done)
      onClose()
      await queryClient.invalidateQueries({ queryKey: trustedDevicesQuery.queryKey })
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
              : '해제하면 다음 로그인부터 이 기기에서도 추가 인증을 해요. 계정 비밀번호로 확인해요.'}
          </DialogDescription>
        </DialogHeader>
        {target?.names ? (
          <ul className="flex flex-col gap-0.5 rounded-md border bg-tint px-3.5 py-3 text-[13px]">
            {target.names.slice(0, 5).map((name, index) => (
              <li key={index} className="truncate">
                {name}
              </li>
            ))}
            {target.names.length > 5 ? <li className="text-ink-3">외 {target.names.length - 5}개</li> : null}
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
