import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { authClient } from '@/lib/auth-client'
import { formatDateTime, formatDay } from '@/lib/format'
import { PasskeyNameDialog } from './passkey-dialog'
import { useReverification } from './reverify'
import { RowMenu, SubRow } from './row'

type PasskeyRow = { id: string; name?: string | null; createdAt?: string | Date | null }

const DEFAULT_PASSKEY_NAME = '내 패스키'
const SHOWN = 5

/** The account's passkeys: what the methods list needs to show them, add one, rename and delete. */
export function usePasskeys(enabled: boolean) {
  const queryClient = useQueryClient()
  const [target, setTarget] = useState<PasskeyRow | null>(null)
  const [renaming, setRenaming] = useState<PasskeyRow | null>(null)
  const [adding, setAdding] = useState(false)
  const [all, setAll] = useState(false)
  const reverify = useReverification()
  const { data, isPending, error } = useQuery({
    queryKey: ['security', 'passkeys'],
    enabled,
    queryFn: async () => {
      const result = await authClient.passkey.listUserPasskeys()
      if (result.error) throw new Error(result.error.message ?? 'Failed to load passkeys')
      return result.data as PasskeyRow[]
    },
  })

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['security', 'passkeys'] })

  const add = useMutation({
    mutationFn: async (name: string) => {
      const result = await authClient.passkey.addPasskey({ name })
      if (result?.error) throw new Error(result.error.message ?? 'Failed to add passkey')
    },
    onSuccess: () => {
      toast.success('패스키를 등록했어요.')
      return refresh()
    },
    onError: () => toast.error('패스키를 등록하지 못했어요.'),
    onSettled: () => setAdding(false),
  })

  const rename = useMutation({
    mutationFn: async ({ id, name }: { id: string; name: string }) => {
      const result = await authClient.passkey.updatePasskey({ id, name })
      if (result.error) throw new Error(result.error.message ?? 'Failed to rename passkey')
    },
    onSuccess: () => {
      toast.success('패스키 이름을 바꿨어요.')
      return refresh()
    },
    onError: () => toast.error('패스키 이름을 바꾸지 못했어요.'),
    onSettled: () => setRenaming(null),
  })

  const remove = useMutation({
    mutationFn: async (id: string) => {
      const result = await authClient.passkey.deletePasskey({ id })
      if (result.error) throw new Error(result.error.message ?? 'Failed to delete passkey')
    },
    onSuccess: () => {
      toast.success('패스키를 삭제했어요.')
      return refresh()
    },
    onError: () => toast.error('패스키를 삭제하지 못했어요.'),
    onSettled: () => setTarget(null),
  })

  const passkeys = data ?? []
  const list = passkeys.length ? (
    <ul className="flex flex-col pb-1.5">
      {(all ? passkeys : passkeys.slice(0, SHOWN)).map((passkey) => (
        <SubRow
          key={passkey.id}
          title={passkey.name || '패스키'}
          hint={passkey.createdAt ? <span title={formatDateTime(passkey.createdAt)}>{formatDay(passkey.createdAt)} 등록</span> : null}
          actions={
            <RowMenu label={passkey.name || '패스키'} disabled={rename.isPending || remove.isPending}>
              <DropdownMenuItem onSelect={() => setRenaming(passkey)}>이름 바꾸기</DropdownMenuItem>
              <DropdownMenuItem variant="destructive" onSelect={() => setTarget(passkey)}>
                삭제
              </DropdownMenuItem>
            </RowMenu>
          }
        />
      ))}
      {!all && passkeys.length > SHOWN ? (
        <li className="pl-9">
          <Button variant="ghost" size="sm" className="max-md:min-h-10" onClick={() => setAll(true)}>
            {passkeys.length - SHOWN}개 더 보기
          </Button>
        </li>
      ) : null}
    </ul>
  ) : null

  const dialogs = (
    <>
      {reverify.dialog}
      <PasskeyNameDialog
        key={adding ? 'add-open' : 'add-closed'}
        open={adding}
        initialName={DEFAULT_PASSKEY_NAME}
        title="패스키 추가"
        description="나중에 구분할 수 있게 이름을 정하세요. 다음 단계에서 브라우저가 패스키 만들기를 안내해요."
        confirmLabel="계속"
        pending={add.isPending}
        onConfirm={(name) => add.mutate(name)}
        onCancel={() => setAdding(false)}
      />
      <PasskeyNameDialog
        key={renaming?.id ?? 'rename-closed'}
        open={renaming !== null}
        initialName={renaming?.name || DEFAULT_PASSKEY_NAME}
        title="패스키 이름 바꾸기"
        description="이름만 바뀌고 로그인 방법은 그대로예요."
        confirmLabel="저장"
        pending={rename.isPending}
        onConfirm={(name) => renaming && rename.mutate({ id: renaming.id, name })}
        onCancel={() => setRenaming(null)}
      />
      <ConfirmDialog
        open={target !== null}
        title="이 패스키를 삭제할까요?"
        description={
          passkeys.length <= 1
            ? '마지막 패스키예요. 삭제하면 이 기기나 보안 키로는 더 이상 로그인할 수 없어요. 다른 로그인 방법이 있는지 먼저 확인하세요.'
            : '삭제하면 이 패스키로는 더 이상 로그인할 수 없고, 되돌릴 수 없어요.'
        }
        details={target ? [{ label: '이름', value: target.name || '패스키' }, { label: '등록일', value: formatDateTime(target.createdAt) }] : []}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => target && remove.mutate(target.id)}
        onCancel={() => setTarget(null)}
      />
    </>
  )

  return {
    /** Null until the list is read, so nothing is suggested on a guess. */
    count: !enabled || isPending || error ? null : passkeys.length,
    failed: enabled && Boolean(error),
    adding: add.isPending,
    // Adding a passkey needs the same fresh password and second check as any factor.
    add: () => void reverify.ask(() => setAdding(true)),
    list,
    dialogs,
  }
}
