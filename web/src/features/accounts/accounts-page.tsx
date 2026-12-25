import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { membershipsQuery, ORGANIZATION_KIND_LABELS, ROLE_LABELS } from '@/lib/accounts'
import { formatDateTime } from '@/lib/format'
import { dropInvite, heldInvite } from '@/lib/invite'

export function AccountsPage() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useQuery(membershipsQuery)

  const switchTo = useMutation({
    mutationFn: (accountId: string) =>
      apiFetch('/api/accounts/switch', { method: 'POST', body: JSON.stringify({ accountId }) }),
    onSuccess: async () => {
      toast.success('활성 조직을 바꿨어요.')
      await queryClient.invalidateQueries({ queryKey: membershipsQuery.queryKey })
    },
    onError: () => toast.error('조직을 바꾸지 못했어요.'),
  })

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="조직" description="일할 조직을 바꾸거나 초대 코드로 새 조직에 참여해요." />

      <InvitationSection />

      <section className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">내 조직</h2>
          {/* Only with a second organization is there anything to choose. */}
          {data && data.accounts.length > 1 ? <p className="text-[13px] text-ink-2">고른 조직은 이 로그인에만 적용돼요.</p> : null}
        </div>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>조직 목록을 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : isPending ? (
          <Skeleton className="h-20 rounded-lg" />
        ) : data.accounts.length === 0 ? (
          <p className="text-[13px] text-ink-2">속한 조직이 없어요. 초대 코드를 받았다면 아래에서 참여하세요.</p>
        ) : (
          <ItemGroup className="gap-2">
            {data.accounts.map((membership) => (
              <Item key={membership.account.id} variant="outline">
                <ItemContent className="min-w-0">
                  <ItemTitle>
                    {membership.account.displayName}
                    {membership.account.kind === 'external' ? <Badge variant="outline">{ORGANIZATION_KIND_LABELS.external}</Badge> : null}
                    {membership.role === 'admin' ? <Badge variant="secondary">{ROLE_LABELS.admin}</Badge> : null}
                    {membership.active ? <Badge variant="success">사용 중</Badge> : null}
                  </ItemTitle>
                  <ItemDescription title={`${formatDateTime(membership.grantedAt)}에 참여`}>
                    {membership.account.description ? `${membership.account.description} · ` : ''}조직 ID {membership.account.name}
                  </ItemDescription>
                </ItemContent>
                {membership.active ? null : (
                  <ItemActions>
                    <Button variant="outline" size="sm" className="max-md:min-h-10" disabled={switchTo.isPending} onClick={() => switchTo.mutate(membership.account.id)}>
                      이 조직으로 전환
                    </Button>
                  </ItemActions>
                )}
              </Item>
            ))}
          </ItemGroup>
        )}
      </section>

      <JoinSection />
    </div>
  )
}

function useJoin(done: () => void, failed: () => void) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (token: string) =>
      apiFetch<{ account: { displayName: string } }>('/api/accounts/join', {
        method: 'POST',
        body: JSON.stringify({ token }),
      }),
    onSuccess: async (result) => {
      toast.success(`${result.account.displayName} 조직에 참여했어요.`)
      done()
      await queryClient.invalidateQueries({ queryKey: membershipsQuery.queryKey })
    },
    onError: failed,
  })
}

/** Opened from the button of an invitation mail. */
function InvitationSection() {
  const [token, setToken] = useState(heldInvite)
  const [failed, setFailed] = useState(false)
  const close = () => {
    dropInvite()
    setToken(null)
  }
  const join = useJoin(close, () => {
    dropInvite()
    setFailed(true)
  })
  if (!token) return null
  if (failed) {
    return (
      <Alert variant="destructive">
        <AlertDescription>초대를 수락하지 못했어요. 기한이 지났거나 이미 쓴 초대일 수 있어요. 관리자에게 새 초대를 요청하세요.</AlertDescription>
      </Alert>
    )
  }
  return (
    <Item variant="outline">
      <ItemContent className="min-w-0">
        <ItemTitle>초대받은 조직에 참여할까요?</ItemTitle>
        <ItemDescription>수락하면 내 조직에 바로 추가돼요.</ItemDescription>
      </ItemContent>
      <ItemActions>
        <Button variant="ghost" className="max-md:min-h-10" disabled={join.isPending} onClick={close}>
          나중에
        </Button>
        <Button className="max-md:min-h-10" disabled={join.isPending} onClick={() => join.mutate(token)}>
          {join.isPending ? <Spinner data-icon="inline-start" /> : null}
          초대 수락하기
        </Button>
      </ItemActions>
    </Item>
  )
}

function JoinSection() {
  const [token, setToken] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const join = useJoin(
    () => {
      setToken('')
      setFailure(null)
    },
    // The server answers every bad code the same way; so does the screen.
    () => setFailure('초대 코드를 사용할 수 없어요. 코드를 확인하거나 새 초대를 요청하세요.'),
  )

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!token.trim()) return setFailure('초대 코드를 입력하세요.')
    setFailure(null)
    join.mutate(token.trim())
  }

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">초대 코드로 참여</h2>
      <form onSubmit={submit} noValidate>
        <FieldGroup>
          <Field data-invalid={failure ? true : undefined}>
            <FieldLabel htmlFor="join-token">초대 코드</FieldLabel>
            <div className="flex max-w-md gap-2">
              <Input
                id="join-token"
                autoComplete="off"
                spellCheck={false}
                className="font-mono"
                aria-invalid={failure ? true : undefined}
                value={token}
                onChange={(event) => setToken(event.target.value)}
              />
              <Button type="submit" className="max-md:min-h-10" disabled={join.isPending}>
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
