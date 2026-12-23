import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRoundIcon, LaptopMinimalIcon, LogOutIcon, MoreHorizontalIcon, ShieldCheckIcon, Trash2Icon, UserCheckIcon, UserXIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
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
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { ADMIN_ROLE_DESCRIPTIONS } from '@/lib/admin-roles'
import { sessionQuery } from '@/lib/queries'
import { useAdminAccess } from '@/lib/use-admin-access'
import { endAllSessions, serverText } from './people-data'

export type ManagedUser = {
  id: string
  name: string
  email: string
  role?: string | null
  banned?: boolean | null
}

type Action = 'ban' | 'unban' | 'grant-admin' | 'revoke-admin' | 'sessions' | 'unlock' | 'devices'

type Lockdown = { id: string; reason: string; createdAt: string; liftedAt: string | null }

const COPY: Record<Action, { title: (u: ManagedUser) => string; body: string; confirm: string; done: string; destructive?: boolean }> = {
  ban: {
    title: (u) => `${u.email}을(를) 비활성화할까요?`,
    body: '이 사용자는 더 이상 로그인할 수 없고, 열려 있는 세션과 신뢰한 기기가 모두 끝나요. 데이터는 지워지지 않으며 언제든 다시 활성화할 수 있어요.',
    confirm: '비활성화',
    done: '사용자를 비활성화했어요.',
    destructive: true,
  },
  unban: {
    title: (u) => `${u.email}을(를) 다시 활성화할까요?`,
    body: '다시 로그인할 수 있게 돼요.',
    confirm: '활성화',
    done: '사용자를 활성화했어요.',
  },
  'grant-admin': {
    title: (u) => `${u.email}에게 최고 관리자 역할을 줄까요?`,
    body: `${ADMIN_ROLE_DESCRIPTIONS.admin} 일부 업무만 맡기려면 사용자 화면의 관리자 탭에서 역할을 골라 주세요.`,
    confirm: '최고 관리자로 지정',
    done: '최고 관리자로 지정했어요.',
  },
  'revoke-admin': {
    title: (u) => `${u.email}의 최고 관리자 역할을 해제할까요?`,
    body: '일반 사용자로 바뀌어 관리 화면을 열 수 없게 돼요. 다른 관리자 역할도 함께 사라져요.',
    confirm: '역할 해제',
    done: '최고 관리자 역할을 해제했어요.',
    destructive: true,
  },
  unlock: {
    title: (u) => `${u.email}의 잠금을 풀까요?`,
    body: '사용자가 직접 잠근 계정이거나 비상 조치로 잠긴 계정이에요. 풀어도 비밀번호 등록이 지워진 상태라서, 풀고 나면 새 비밀번호를 정하는 링크를 바로 보내요. 세션과 신뢰한 기기는 이미 끝난 상태 그대로예요.',
    confirm: '잠금 해제',
    done: '잠금을 풀었어요. 이어서 비밀번호 설정 링크를 보내요.',
  },
  devices: {
    title: (u) => `${u.email}의 신뢰한 기기를 모두 해제할까요?`,
    body: '다음 로그인부터 모든 기기에서 추가 인증을 다시 해요. 지금 열려 있는 세션은 그대로이니, 도용이 의심되면 모든 세션 종료도 함께 하세요.',
    confirm: '신뢰 해제',
    done: '신뢰한 기기를 모두 해제했어요.',
    destructive: true,
  },
  sessions: {
    title: (u) => `${u.email}의 모든 세션을 끝낼까요?`,
    body: '이 사용자가 로그인해 둔 모든 기기에서 로그아웃돼요. 계정 자체는 그대로예요.',
    confirm: '세션 종료',
    done: '모든 세션을 종료했어요.',
    destructive: true,
  },
}

/**
 * Everything that can be done to one account. The full administrator gets the menu; a helpdesk administrator
 * may only end sessions here, so that is a plain button; whoever may do nothing gets nothing.
 */
export function UserActions({
  user,
  currentUserId,
  onUnlocked,
  triggerSize = 'icon-sm',
}: {
  user: ManagedUser
  currentUserId: string | undefined
  /** Called after a lockdown is lifted so the page can offer the password-setup link. */
  onUnlocked?: (user: ManagedUser) => void
  /** `icon` (36px) beside default-size buttons in a page header; `icon-sm` (30px) in table rows. */
  triggerSize?: 'icon' | 'icon-sm'
}) {
  const queryClient = useQueryClient()
  const { superAdmin, can, canChange } = useAdminAccess()
  const [action, setAction] = useState<Action | null>(null)
  const lockdowns = useQuery({
    queryKey: ['admin', 'lockdown', user.id],
    queryFn: () => apiFetch<{ lockdowns: Lockdown[] }>(`/api/security/account-lockdown/user/${user.id}`),
    enabled: superAdmin && Boolean(user.banned),
    staleTime: 10_000,
  })
  const locked = Boolean(user.banned) && Boolean(lockdowns.data?.lockdowns.some((entry) => !entry.liftedAt))
  const isAdmin = Boolean(user.role?.split(',').includes('admin'))
  const isSelf = user.id === currentUserId

  const run = useMutation({
    mutationFn: async (kind: Action) => {
      if (kind === 'unlock') {
        await apiFetch(`/api/security/account-lockdown/user/${user.id}/unlock`, { method: 'POST', body: '{}' })
        return
      }
      if (kind === 'devices') {
        await apiFetch(`/api/security/trusted-devices/user/${user.id}`, { method: 'DELETE' })
        return
      }
      if (kind === 'sessions' && !superAdmin) {
        await endAllSessions(user.id)
        return
      }
      const result =
        kind === 'ban'
          ? await authClient.admin.banUser({ userId: user.id })
          : kind === 'unban'
            ? await authClient.admin.unbanUser({ userId: user.id })
            : kind === 'sessions'
              ? await authClient.admin.revokeUserSessions({ userId: user.id })
              : await authClient.admin.setRole({ userId: user.id, role: kind === 'grant-admin' ? 'admin' : 'user' })
      if (result.error) throw new Error(result.error.message ?? 'failed')
    },
    onSuccess: async (_, kind) => {
      toast.success(COPY[kind].done)
      setAction(null)
      if (kind === 'unlock') onUnlocked?.(user)
      await queryClient.invalidateQueries({ queryKey: ['admin', 'users'] })
      if (isSelf) await queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey })
    },
    onError: (error) => {
      toast.error(serverText(error, '처리하지 못했어요.'))
      setAction(null)
    },
  })

  const copy = action ? COPY[action] : null

  // Bringing a deactivated account back is not here for a helpdesk administrator: the role may call
  // POST /api/admin/users/:id/unban, but the server has no such route yet, and the one below refuses the role.
  const endsSessions = !isSelf && canChange(user) && can('DELETE', `/api/admin/users/${user.id}/sessions/id`)
  if (!superAdmin && !endsSessions) return null

  return (
    <>
      {!superAdmin ? (
        <Button variant="outline" onClick={() => setAction('sessions')}>
          <LogOutIcon data-icon="inline-start" />
          모든 세션 종료
        </Button>
      ) : (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size={triggerSize} aria-label={`${user.email} 더 보기`}>
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-52">
            {isAdmin ? (
              <DropdownMenuItem disabled={isSelf} onSelect={() => setAction('revoke-admin')}>
                <ShieldCheckIcon />
                최고 관리자 해제
              </DropdownMenuItem>
            ) : (
              <DropdownMenuItem onSelect={() => setAction('grant-admin')}>
                <ShieldCheckIcon />
                최고 관리자로 지정
              </DropdownMenuItem>
            )}
            <DropdownMenuItem disabled={isSelf} onSelect={() => setAction('sessions')}>
              <LogOutIcon />
              모든 세션 종료
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => setAction('devices')}>
              <LaptopMinimalIcon />
              신뢰한 기기 해제
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            {locked ? (
              <DropdownMenuItem onSelect={() => setAction('unlock')}>
                <KeyRoundIcon />
                잠금 해제
              </DropdownMenuItem>
            ) : user.banned ? (
              <DropdownMenuItem onSelect={() => setAction('unban')}>
                <UserCheckIcon />
                다시 활성화
              </DropdownMenuItem>
            ) : (
              <DropdownMenuItem variant="destructive" disabled={isSelf} onSelect={() => setAction('ban')}>
                <UserXIcon />
                비활성화
              </DropdownMenuItem>
            )}
            <DropdownMenuItem variant="destructive" disabled title="계정을 지우면 연동 앱의 계정을 함께 정리해야 하는데, 중간에 실패해도 안전하게 되돌리는 방법이 아직 없어 막아 두었어요. 대신 ‘비활성화’를 쓰세요.">
              <Trash2Icon />
              사용자 삭제 (준비 중)
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      )}

      <AlertDialog open={action !== null} onOpenChange={(open) => !open && !run.isPending && setAction(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{copy?.title(user)}</AlertDialogTitle>
            <AlertDialogDescription>{copy?.body}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={run.isPending}>취소</AlertDialogCancel>
            <AlertDialogAction
              variant={copy?.destructive ? 'destructive' : 'default'}
              disabled={run.isPending}
              onClick={(event) => {
                event.preventDefault()
                if (action) run.mutate(action)
              }}
            >
              {copy?.confirm}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
