import { useMutation, useQueryClient } from '@tanstack/react-query'
import { KeyRoundIcon, LaptopMinimalIcon, LogOutIcon, MoreHorizontalIcon, ShieldCheckIcon, Trash2Icon, UserCheckIcon, UserXIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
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
import { useLockedDown } from './list-data'
import { UserRemovalDialog } from './user-removal-dialog'

export type ManagedUser = {
  id: string
  name: string
  email: string
  role?: string | null
  banned?: boolean | null
}

type Action = 'ban' | 'unban' | 'grant-admin' | 'revoke-admin' | 'sessions' | 'unlock' | 'devices'

const COPY: Record<Action, { title: (u: ManagedUser) => string; body: string; confirm: string; done: string; destructive?: boolean }> = {
  ban: {
    title: (u) => `${u.email}을(를) 비활성화할까요?`,
    body: '더는 로그인할 수 없고, 열려 있는 세션과 신뢰한 기기가 모두 끝나요. 데이터는 그대로라서 언제든 다시 활성화할 수 있어요.',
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
    body: '사용자가 직접 잠갔거나 비상 조치로 잠긴 계정이에요. 잠글 때 비밀번호가 지워졌으니, 풀고 나면 새 비밀번호를 정하는 링크를 바로 보내요. 끝난 세션과 신뢰한 기기는 되살아나지 않아요.',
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
 * may only end sessions here, so that is a plain button; whoever may do nothing gets nothing. On the person's
 * own page (`surface="page"`) stopping their access has its own button beside the menu.
 */
export function UserActions({
  user,
  currentUserId,
  onUnlocked,
  surface = 'row',
  children,
}: {
  user: ManagedUser
  currentUserId: string | undefined
  /** Called after a lockdown is lifted so the page can offer the password-setup link. */
  onUnlocked?: (user: ManagedUser) => void
  surface?: 'row' | 'page'
  /** The caller's own menu entries (the full administrator's menu only), above the account actions. */
  children?: ReactNode
}) {
  const queryClient = useQueryClient()
  const { superAdmin, can, canChange } = useAdminAccess()
  const [action, setAction] = useState<Action | null>(null)
  const [removing, setRemoving] = useState(false)
  const locked = useLockedDown(user.id, superAdmin && Boolean(user.banned))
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
      await queryClient.invalidateQueries({ queryKey: ['admin', 'lockdown', user.id] })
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

  const access = locked
    ? { kind: 'unlock' as const, icon: KeyRoundIcon, label: '잠금 해제', danger: false }
    : user.banned
      ? { kind: 'unban' as const, icon: UserCheckIcon, label: '다시 활성화', danger: false }
      : { kind: 'ban' as const, icon: UserXIcon, label: '비활성화', danger: true }
  // Nobody may deactivate the account they are signed in with.
  const accessBlocked = access.kind === 'ban' && isSelf

  return (
    <>
      {!superAdmin ? (
        <Button variant="outline" size={surface === 'page' ? 'default' : 'sm'} onClick={() => setAction('sessions')}>
          <LogOutIcon data-icon="inline-start" />
          모든 세션 종료
        </Button>
      ) : (
        <>
          {surface === 'page' && !accessBlocked ? (
            <Button variant={access.danger ? 'destructive-ghost' : 'outline'} onClick={() => setAction(access.kind)}>
              <access.icon data-icon="inline-start" />
              {access.label}
            </Button>
          ) : null}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size={surface === 'page' ? 'icon' : 'icon-sm'} className="max-md:size-10" aria-label={`${user.email} 더 보기`}>
                <MoreHorizontalIcon />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              {children}
              {children ? <DropdownMenuSeparator /> : null}
              <DropdownMenuItem disabled={isSelf} onSelect={() => setAction('sessions')}>
                <LogOutIcon />
                모든 세션 종료
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => setAction('devices')}>
                <LaptopMinimalIcon />
                신뢰한 기기 해제
              </DropdownMenuItem>
              <DropdownMenuItem disabled={isAdmin && isSelf} onSelect={() => setAction(isAdmin ? 'revoke-admin' : 'grant-admin')}>
                <ShieldCheckIcon />
                {isAdmin ? '최고 관리자 해제' : '최고 관리자로 지정'}
              </DropdownMenuItem>
              {surface === 'row' ? (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem variant={access.danger ? 'destructive' : 'default'} disabled={accessBlocked} onSelect={() => setAction(access.kind)}>
                    <access.icon />
                    {access.label}
                  </DropdownMenuItem>
                </>
              ) : null}
              {!isSelf ? (
                <>
                  {surface === 'row' ? null : <DropdownMenuSeparator />}
                  <DropdownMenuItem variant="destructive" onSelect={() => setRemoving(true)}>
                    <Trash2Icon />
                    유저 삭제
                  </DropdownMenuItem>
                </>
              ) : null}
            </DropdownMenuContent>
          </DropdownMenu>
        </>
      )}

      {superAdmin && !isSelf ? <UserRemovalDialog key={user.id} user={user} open={removing} onClose={() => setRemoving(false)} /> : null}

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
