import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { identityProvidersQuery, KIND_INFO, providerFailure, type IdentityProvider } from '@/lib/identity-providers'
import { IdentityProviderDialog } from './identity-provider-dialog'

/** Outside services whose accounts may sign in here. */
export function IdentityProvidersTab() {
  const queryClient = useQueryClient()
  const query = useQuery(identityProvidersQuery)
  const [editing, setEditing] = useState<IdentityProvider | 'new' | null>(null)
  const [removing, setRemoving] = useState<IdentityProvider | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: identityProvidersQuery.queryKey })

  const toggle = useMutation({
    mutationFn: (provider: IdentityProvider) => apiFetch(`/api/admin/identity-providers/${provider.slug}/${provider.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: (_, provider) => toast.success(provider.enabled ? '외부 로그인을 껐어요.' : '외부 로그인을 켰어요.'),
    onError: (error) => toast.error(providerFailure(error, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (provider: IdentityProvider) => apiFetch(`/api/admin/identity-providers/${provider.slug}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('외부 로그인을 삭제했어요.'),
    onError: (error) => toast.error(providerFailure(error, '삭제하지 못했어요.')),
    onSettled: async () => {
      setRemoving(null)
      await refresh()
    },
  })

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <p className="max-w-2xl text-[13px] text-ink-2">
          Google, Microsoft, Okta 같은 외부 서비스의 계정으로 WorkPass에 로그인할 수 있게 해요. 켜 둔 서비스만 로그인 화면에 보이고, 삭제하려면 먼저 꺼야 해요.
        </p>
        <Button size="sm" onClick={() => setEditing('new')}>
          <PlusIcon data-icon="inline-start" />
          외부 로그인 추가
        </Button>
      </div>
      {query.isPending ? (
        <Skeleton className="h-24 w-full rounded-md" />
      ) : query.error ? (
        <Alert variant="destructive">
          <AlertDescription>외부 로그인 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : query.data.length === 0 ? (
        <p className="py-8 text-center text-sm text-ink-2">연결한 외부 로그인이 없어요.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>이름</TableHead>
              <TableHead>종류</TableHead>
              <TableHead>이메일 도메인</TableHead>
              <TableHead>사용</TableHead>
              <TableHead className="w-24" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {query.data.map((provider) => (
              <TableRow key={provider.id}>
                <TableCell className="max-w-64 truncate font-medium" title={provider.name}>{provider.name}</TableCell>
                <TableCell className="whitespace-nowrap text-ink-2">{KIND_INFO[provider.kind].label}</TableCell>
                <TableCell className="max-w-64 truncate text-ink-2" title={provider.emailDomains.join(', ')}>{provider.emailDomains.join(', ') || '제한 없음'}</TableCell>
                <TableCell>
                  <Switch aria-label={`${provider.name} 사용`} checked={provider.enabled} disabled={toggle.isPending} onCheckedChange={() => toggle.mutate(provider)} />
                </TableCell>
                <TableCell className="text-right whitespace-nowrap">
                  <Button variant="ghost" size="icon-sm" aria-label={`${provider.name} 수정`} onClick={() => setEditing(provider)}>
                    <PencilIcon />
                  </Button>
                  <Button variant="destructive-ghost" size="icon-sm" aria-label={`${provider.name} 삭제`} title={provider.enabled ? '먼저 끄세요' : undefined} disabled={provider.enabled} onClick={() => setRemoving(provider)}>
                    <Trash2Icon />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}

      {editing !== null ? <IdentityProviderDialog key={editing === 'new' ? 'new' : editing.id} provider={editing === 'new' ? null : editing} onClose={() => setEditing(null)} /> : null}
      <ConfirmDialog
        open={removing !== null}
        title="이 외부 로그인을 삭제할까요?"
        description="연결 설정과 비밀키가 지워지고, 이 서비스의 계정으로는 더 로그인할 수 없어요. WorkPass 계정은 그대로 남아요."
        details={removing ? [{ label: '이름', value: removing.name }, { label: '발급자', value: removing.issuer }] : undefined}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => removing && remove.mutate(removing)}
        onCancel={() => setRemoving(null)}
      />
    </div>
  )
}
