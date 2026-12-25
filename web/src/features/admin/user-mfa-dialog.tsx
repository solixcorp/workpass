import { ConfirmAction } from '@/components/confirm-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ArrowRightIcon, BellRingIcon, KeyRoundIcon, MessageSquareIcon, PlusIcon, SmartphoneIcon, Trash2Icon, type LucideIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { formatDay } from '@/lib/format'
import { useAdminAccess } from '@/lib/use-admin-access'
import { serverText } from './people-data'

type UserMfa = {
  required: boolean
  /** The rule that requires it; null when none does. */
  requiredBy: 'everyone' | 'admins' | 'app_policy' | null
  enrolled: boolean
  twoFactorEnabled: boolean
  authenticatorApp: boolean
  hotpTokens: Array<{ id: string; label: string; createdAt: string; verified: boolean }>
  /** Phones and tablets that approve a sign-in; a computer registered earlier no longer can. */
  approvalDevices: Array<{ id: string; label: string; createdAt: string; usable: boolean }>
  allowed: { totp: boolean; otp: boolean; hotp: boolean; duo: boolean }
}

const REQUIRED_BY = {
  everyone: '모든 사용자가 2차 인증을 해야 하도록 설정돼 있어요.',
  admins: '관리자는 2차 인증을 해야 하도록 설정돼 있어요.',
  app_policy: 'WorkPass 앱의 접근 정책에서 2차 인증을 요구해요.',
} as const

const OFF = '설정에서 꺼져 있어서 지금은 쓸 수 없어요.'

/** What this person set up themselves or was given, one line each; nothing that is not there. */
function registered(data: UserMfa): Array<{ key: string; icon: LucideIcon; title: string; note: string | null; token?: string }> {
  return [
    ...(data.authenticatorApp ? [{ key: 'totp', icon: SmartphoneIcon, title: '인증 앱', note: data.allowed.totp ? null : OFF }] : []),
    ...(data.twoFactorEnabled ? [{ key: 'otp', icon: MessageSquareIcon, title: '이메일·문자 코드', note: data.allowed.otp ? null : OFF }] : []),
    ...data.approvalDevices.map((device) => ({
      key: device.id,
      icon: BellRingIcon,
      title: device.label,
      note: device.usable ? `승인 기기 · ${formatDay(device.createdAt)} 등록` : '컴퓨터라서 더는 승인에 쓸 수 없어요.',
    })),
    ...data.hotpTokens.map((token) => ({
      key: token.id,
      icon: KeyRoundIcon,
      title: token.label,
      note: !data.allowed.hotp ? `보안 토큰 · ${OFF}` : token.verified ? `보안 토큰 · ${formatDay(token.createdAt)} 등록` : '보안 토큰 · 사용자가 코드를 확인하지 않아서 아직 쓸 수 없어요.',
      token: token.id,
    })),
  ]
}

/** Whether it is compulsory, why, and where that is decided. There is no switch for one person. */
function Requirement({ data }: { data: UserMfa }) {
  const { superAdmin } = useAdminAccess()
  const where = data.requiredBy === 'app_policy'
    ? { to: '/admin/applications', label: '앱 접근 정책 열기' } as const
    : { to: '/admin/settings', label: data.required ? '필수 설정 열기' : '필수로 바꾸러 가기' } as const
  return (
    <section className="flex flex-col gap-3 rounded-lg border px-4 py-3.5">
      <div className="flex flex-col gap-1 text-[13px]">
        <h3 className="text-sm font-semibold text-ink">{data.required ? '이 사용자는 2차 인증이 필수예요' : '이 사용자는 2차 인증이 필수가 아니에요'}</h3>
        <p className="text-ink-2">
          {data.requiredBy
            ? REQUIRED_BY[data.requiredBy]
            : data.enrolled
              ? '스스로 등록해서, 로그인할 때 2차 인증을 하고 있어요.'
              : '등록하지 않아도 로그인할 수 있어요.'}
        </p>
        {data.required && !data.enrolled ? <p className="text-ink-2">아직 등록하지 않아서, 다음에 로그인하면 등록 화면이 먼저 나와요.</p> : null}
        {data.required ? null : (
          <p className="text-ink-2">
            {superAdmin
              ? '필수로 하려면 설정에서 ‘관리자만’이나 ‘모든 사용자’를 고르세요. 한 사람만 필수로 정할 수는 없어요.'
              : '필수로 하려면 최고 관리자에게 설정을 바꿔 달라고 요청하세요.'}
          </p>
        )}
      </div>
      {superAdmin ? (
        <Button asChild variant="outline" size="sm" className="w-fit max-md:h-10">
          <Link to={where.to} search={(where.to === '/admin/settings' ? { section: 'mfa' } : {}) as never}>
            {where.label}
            <ArrowRightIcon data-icon="inline-end" />
          </Link>
        </Button>
      ) : null}
    </section>
  )
}

export type MfaUser = { id: string; name: string; email: string }

/** What a user has set up, plus the administrator's recovery actions. */
export function UserMfaDialog({ user, onClose }: { user: MfaUser | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const key = ['admin', 'user-mfa', user?.id] as const
  const { data, isPending, error } = useQuery({
    queryKey: key,
    enabled: user !== null,
    queryFn: () => apiFetch<UserMfa>(`/api/admin/users/${user!.id}/mfa`),
  })
  const [label, setLabel] = useState('')
  const [seed, setSeed] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)
  const [adding, setAdding] = useState(false)

  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: key }),
      user ? queryClient.invalidateQueries({ queryKey: ['admin', 'users', 'detail', user.id] }) : undefined,
    ])

  /** A token key typed for one person must not wait in the form for the next. */
  function close() {
    setLabel('')
    setSeed('')
    setFailure(null)
    setAdding(false)
    onClose()
  }

  const attach = useMutation({
    mutationFn: () =>
      apiFetch(`/api/admin/users/${user!.id}/mfa/hotp`, {
        method: 'POST',
        body: JSON.stringify({ label: label.trim(), secretBase32: seed }),
      }),
    onSuccess: async () => {
      setFailure(null)
      setLabel('')
      setSeed('')
      setAdding(false)
      toast.success('토큰을 추가했어요.')
      await refresh()
    },
    onError: (cause: unknown) => setFailure(serverText(cause, '토큰을 추가하지 못했어요.')),
  })

  const remove = useMutation({
    mutationFn: (tokenId: string) =>
      apiFetch(`/api/admin/users/${user!.id}/mfa/hotp/${tokenId}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('토큰을 삭제했어요.')
      await refresh()
    },
    onError: (cause: unknown) => toast.error(serverText(cause, '토큰을 삭제하지 못했어요.')),
  })

  const reset = useMutation({
    mutationFn: () => apiFetch(`/api/admin/users/${user!.id}/mfa/reset`, { method: 'POST', body: '{}' }),
    onSuccess: async () => {
      setConfirmReset(false)
      toast.success('2차 인증을 초기화했어요.')
      await refresh()
    },
    onError: (cause: unknown) => {
      setConfirmReset(false)
      toast.error(serverText(cause, '2차 인증을 초기화하지 못했어요.'))
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    attach.mutate()
  }

  const methods = data ? registered(data) : []

  return (
    <>
      <Dialog open={user !== null} onOpenChange={(open) => !open && close()}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>2차 인증 관리</DialogTitle>
            <DialogDescription>{user ? `${user.name} · ${user.email}` : null}</DialogDescription>
          </DialogHeader>

          {error ? (
            <Alert variant="destructive">
              <AlertDescription>정보를 불러오지 못했어요.</AlertDescription>
            </Alert>
          ) : isPending || !data ? (
            <Skeleton className="h-40 rounded-lg" />
          ) : (
            <div className="flex flex-col gap-6">
              <Requirement data={data} />

              <section className="flex flex-col gap-2">
                <h3 className="text-sm font-semibold text-ink">등록한 방법</h3>
                {methods.length === 0 ? (
                  <p className="text-[13px] text-ink-2">아직 없어요. 인증 앱이나 휴대폰은 사용자가 자기 보안 화면에서 직접 등록해요.</p>
                ) : (
                  <ul className="flex flex-col divide-y rounded-lg border">
                    {methods.map(({ key: id, icon: Icon, title, note, token }) => (
                      <li key={id} className="flex min-h-12 items-center gap-3 px-4 py-2.5">
                        <Icon aria-hidden="true" className="size-4 shrink-0 text-ink-2" />
                        <span className="flex min-w-0 flex-1 flex-col">
                          <span className="text-sm font-medium break-words text-ink">{title}</span>
                          {note ? <span className="text-xs text-ink-2">{note}</span> : null}
                        </span>
                        {token ? (
                          <ConfirmAction
                            title="이 사용자의 보안 토큰을 삭제할까요?"
                            description="삭제하면 이 토큰으로는 추가 인증을 할 수 없고 되돌릴 수 없어요. 사용자가 다른 방법으로 인증할 수 있는지 확인하세요."
                            details={[{ label: '토큰', value: title }]}
                            confirmLabel="삭제"
                            onConfirm={() => remove.mutate(token)}
                          >
                            <Button variant="destructive-ghost" size="icon-sm" className="max-md:size-10" aria-label={`${title} 삭제`} disabled={remove.isPending}>
                              <Trash2Icon />
                            </Button>
                          </ConfirmAction>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              {data.allowed.hotp ? (
                adding ? (
                  <form onSubmit={submit} noValidate className="flex flex-col gap-4 rounded-lg border px-4 py-4">
                    <FieldGroup>
                      <Field>
                        <FieldLabel htmlFor="admin-hotp-label">토큰 이름</FieldLabel>
                        <Input id="admin-hotp-label" autoFocus maxLength={64} placeholder="예: 회사 보안 토큰 12번" value={label} onChange={(event) => setLabel(event.target.value)} />
                      </Field>
                      <Field data-invalid={failure ? true : undefined}>
                        <FieldLabel htmlFor="admin-hotp-seed">토큰 키 (Base32)</FieldLabel>
                        <Input
                          id="admin-hotp-seed"
                          autoComplete="off"
                          spellCheck={false}
                          className="font-mono"
                          value={seed}
                          onChange={(event) => setSeed(event.target.value)}
                        />
                        <FieldDescription>토큰 제조사가 준 키예요. 저장한 뒤에는 다시 볼 수 없어요.</FieldDescription>
                        {failure ? <FieldError>{failure}</FieldError> : null}
                      </Field>
                    </FieldGroup>
                    <div className="flex gap-2">
                      <Button type="submit" size="sm" className="max-md:h-10" disabled={attach.isPending || !label.trim() || !seed.trim()}>
                        {attach.isPending ? <Spinner data-icon="inline-start" /> : null}
                        추가
                      </Button>
                      <Button type="button" variant="ghost" size="sm" className="max-md:h-10" disabled={attach.isPending} onClick={() => { setAdding(false); setSeed(''); setFailure(null) }}>
                        취소
                      </Button>
                    </div>
                  </form>
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
                    <p className="text-[13px] text-ink-2">숫자를 보여 주는 보안 토큰 기기는 여기서 연결해요.</p>
                    <Button variant="outline" size="sm" className="max-md:h-10" onClick={() => setAdding(true)}>
                      <PlusIcon data-icon="inline-start" />
                      보안 토큰 추가
                    </Button>
                  </div>
                )
              ) : null}
            </div>
          )}

          <DialogFooter className="sm:justify-between">
            <Button variant="destructive-ghost" disabled={!data || methods.length === 0 || reset.isPending} onClick={() => setConfirmReset(true)}>
              2차 인증 초기화
            </Button>
            <Button variant="outline" onClick={close}>
              닫기
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmReset} onOpenChange={(open) => !reset.isPending && setConfirmReset(open)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{user?.email}의 2차 인증을 초기화할까요?</AlertDialogTitle>
            <AlertDialogDescription>
              인증 앱, 이메일·문자 코드, 백업 코드, 승인 기기, 보안 토큰이 모두 지워져요. 패스키는 그대로 있어요. 사용자가 휴대폰을 잃어버렸을 때 쓰세요.{data?.required ? ' 필수 대상이라 다음에 로그인할 때 다시 등록해야 해요.' : ''}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>취소</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={reset.isPending}
              onClick={(event) => {
                event.preventDefault()
                reset.mutate()
              }}
            >
              초기화
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
