import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { BuildingIcon, CheckIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { ORGANIZATION_KIND_LABELS, ROLE_LABELS, type Membership } from '@/lib/accounts'
import { formatDateTime } from '@/lib/format'

export const accountsKey = ['accounts'] as const

export function useAccounts() {
  return useQuery({
    queryKey: accountsKey,
    queryFn: () =>
      apiFetch<{ accounts: Membership[]; activeAccountId: string | null }>('/api/accounts'),
  })
}

export function AccountsPage() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useAccounts()

  const switchTo = useMutation({
    mutationFn: (accountId: string) =>
      apiFetch('/api/accounts/switch', { method: 'POST', body: JSON.stringify({ accountId }) }),
    onSuccess: async () => {
      toast.success('활성 조직을 바꿨어요.')
      await queryClient.invalidateQueries({ queryKey: accountsKey })
    },
    onError: () => toast.error('조직을 바꾸지 못했어요.'),
  })

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="조직" description="속한 조직을 확인하고, 일할 조직을 바꾸거나 새 조직에 참여해요." />

      <section className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">내 조직</h2>
          <p className="text-[13px] text-ink-2">
            지금 일하는 조직을 골라요. 선택은 이 로그인 세션에만 적용돼요. 외부 구성원의 허용 앱 제한은 조직 선택과 관계없이 유지돼요.
          </p>
        </div>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>조직 목록을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : isPending ? (
          <Skeleton className="h-20 rounded-lg" />
        ) : data.accounts.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>속한 조직이 없어요</EmptyTitle>
              <EmptyDescription>초대 코드를 받았다면 아래에서 입력해 참여하세요.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <ItemGroup className="gap-2">
            {data.accounts.map((membership) => (
              <Item key={membership.account.id} variant="outline">
                <ItemMedia variant="icon">
                  <BuildingIcon />
                </ItemMedia>
                <ItemContent>
                  <ItemTitle>
                    {membership.account.displayName}
                    <Badge variant="secondary">{ORGANIZATION_KIND_LABELS[membership.account.kind]}</Badge>
                    <Badge variant="secondary">{ROLE_LABELS[membership.role]}</Badge>
                    {membership.active ? <Badge variant="success">사용 중</Badge> : null}
                  </ItemTitle>
                  <ItemDescription>
                    조직 ID: {membership.account.name}
                  </ItemDescription>
                  <ItemDescription>
                    {membership.account.description || `${formatDateTime(membership.grantedAt)}에 참여`}
                  </ItemDescription>
                </ItemContent>
                <ItemActions>
                  {membership.active ? (
                    <CheckIcon className="text-ink-2" aria-label="사용 중" />
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={switchTo.isPending}
                      onClick={() => switchTo.mutate(membership.account.id)}
                    >
                      이 조직으로 전환
                    </Button>
                  )}
                </ItemActions>
              </Item>
            ))}
          </ItemGroup>
        )}
      </section>

      <JoinSection />
    </div>
  )
}

function JoinSection() {
  const queryClient = useQueryClient()
  const [token, setToken] = useState('')
  const [failure, setFailure] = useState<string | null>(null)

  const join = useMutation({
    mutationFn: () =>
      apiFetch<{ account: { displayName: string } }>('/api/accounts/join', {
        method: 'POST',
        body: JSON.stringify({ token: token.trim() }),
      }),
    onSuccess: async (result) => {
      toast.success(`${result.account.displayName} 조직에 참여했어요.`)
      setToken('')
      setFailure(null)
      await queryClient.invalidateQueries({ queryKey: accountsKey })
    },
    // The server answers every bad code the same way; so does the screen.
    onError: () => setFailure('초대 코드를 사용할 수 없어요. 코드를 확인하거나 새 초대를 요청하세요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    join.mutate()
  }

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">초대 코드로 참여</h2>
      <form onSubmit={submit} noValidate>
        <FieldGroup>
          <Field data-invalid={failure ? true : undefined}>
            <FieldLabel htmlFor="join-token">초대 코드</FieldLabel>
            <div className="flex gap-2">
              <Input
                id="join-token"
                autoComplete="off"
                spellCheck={false}
                className="font-mono"
                value={token}
                onChange={(event) => setToken(event.target.value)}
              />
              <Button type="submit" disabled={join.isPending || !token.trim()}>
                {join.isPending ? <Spinner data-icon="inline-start" /> : null}
                참여
              </Button>
            </div>
            <FieldDescription>코드는 한 번만 쓸 수 있어요.</FieldDescription>
            {failure ? <FieldError>{failure}</FieldError> : null}
          </Field>
        </FieldGroup>
      </form>
    </section>
  )
}
