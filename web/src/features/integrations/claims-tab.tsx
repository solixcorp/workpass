import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { useAdminAccess } from '@/lib/use-admin-access'
import { accountsQuery } from '@/lib/accounts'
import { apiFetch } from '@/lib/api'
import { prepareAllowlist, serverText } from './forms'
import { DeleteButton, FormFailure, ListState, SectionHeading } from './hub-parts'
import type { ClaimPolicy, Status, UnpolicedApp } from './types'

type Editing = { subject: string; name: string; policy: Omit<ClaimPolicy, 'subject' | 'applicationName' | 'applicationSlug'>; isNew: boolean }

type Kinds = Pick<ClaimPolicy, 'allowAccountClaims' | 'allowUserAttributes' | 'allowAccountAttributes' | 'allowGroupAttributes'>

const KINDS: Array<{ key: keyof Kinds; label: string; description: string }> = [
  { key: 'allowAccountClaims', label: '소속 조직', description: '사용자가 고른 조직과 그 안의 역할을 알려 줘요.' },
  { key: 'allowUserAttributes', label: '사용자 속성', description: '사용자에게 저장한 속성을 알려 줘요. 예: 부서' },
  { key: 'allowAccountAttributes', label: '조직 속성', description: '조직에 저장한 속성을 알려 줘요.' },
  { key: 'allowGroupAttributes', label: '그룹 속성', description: '사용자가 속한 그룹의 속성을 알려 줘요.' },
]

function KindBadges({ kinds, variant }: { kinds: Kinds; variant: 'secondary' | 'outline' }) {
  const allowed = KINDS.filter((kind) => kinds[kind.key])
  if (allowed.length === 0) return <span className="text-xs text-ink-3">추가로 보내지 않음</span>
  return (
    <div className="flex flex-wrap gap-1">
      {allowed.map((kind) => (
        <Badge key={kind.key} variant={variant}>
          {kind.label}
        </Badge>
      ))}
    </div>
  )
}

/** What each app is allowed to be told about a person, on top of the server-wide switches. */
export function ClaimsTab() {
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: ['admin', 'integrations', 'claims'],
    queryFn: () => apiFetch<{ policies: ClaimPolicy[]; applicationsWithoutPolicy: UnpolicedApp[] }>('/api/admin/claim-release-policies'),
  })
  const status = useQuery({ queryKey: ['admin', 'integrations', 'status'], queryFn: () => apiFetch<Status>('/api/admin/integrations/status') })
  const [editing, setEditing] = useState<Editing | null>(null)
  const [removing, setRemoving] = useState<ClaimPolicy | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'integrations'] })
  const policies = query.data?.policies ?? []
  const unpoliced = query.data?.applicationsWithoutPolicy ?? []

  const remove = useMutation({
    mutationFn: (policy: ClaimPolicy) => apiFetch(`/api/admin/claim-release-policies/${encodeURIComponent(policy.subject)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('설정을 지웠어요. 이 앱에는 기본값을 써요.')
      setRemoving(null)
      await refresh()
    },
    onError: (error) => {
      setRemoving(null)
      toast.error(serverText(error, '지우지 못했어요.'))
    },
  })
  const claims = status.data?.claims
  const off = claims
    ? [...(claims.accountClaimsEnabled ? [] : ['소속 조직과 조직 속성']), ...(claims.attributeClaimsEnabled ? [] : ['사용자 속성과 그룹 속성'])]
    : []

  return (
    <div className="flex flex-col gap-10">
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="앱에 보내는 정보 (클레임)"
          description="이름과 이메일 말고 무엇을 더 알려 줄지 앱마다 정해요. 서버에서 켜 둔 범위 안에서 좁힐 수만 있어요."
        />
        {off.length ? (
          <Alert>
            <AlertDescription>서버에서 {off.join(', ')} 보내기를 꺼 두었어요. 여기서 허용해도 서버에서 켤 때까지는 나가지 않아요.</AlertDescription>
          </Alert>
        ) : null}
        {/* While every app uses the defaults, the table below is the whole answer. */}
        {query.data && policies.length === 0 && unpoliced.length ? null : (
        <ListState
          query={query}
          failed="앱별 설정을 불러오지 못했어요."
          empty={policies.length === 0}
          emptyTitle="따로 정한 앱이 없어요"
          emptyDescription="OIDC나 SAML 앱을 만들면 여기서 보낼 정보를 정할 수 있어요."
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>앱</TableHead>
                <TableHead>보내는 정보</TableHead>
                <TableHead>보낼 속성</TableHead>
                <TableHead className="w-28 bg-background sm:sticky sm:right-0" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {policies.map((policy) => (
                <TableRow key={policy.subject}>
                  <TableCell className="max-w-64 whitespace-normal">
                    <div className="flex min-w-32 flex-col">
                      <span className="font-medium text-ink">{policy.applicationName ?? '삭제된 앱'}</span>
                      <span className="font-mono text-xs break-all text-ink-3">{policy.subject}</span>
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <KindBadges kinds={policy} variant="secondary" />
                  </TableCell>
                  <TableCell className="max-w-56 truncate text-ink-2" title={policy.attributeAllowlist?.join(', ')}>
                    {policy.attributeAllowlist ? policy.attributeAllowlist.join(', ') || '없음' : '모두'}
                  </TableCell>
                  <TableCell className="bg-background sm:sticky sm:right-0">
                    <div className="flex items-center justify-end gap-1.5">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setEditing({ subject: policy.subject, name: policy.applicationName ?? policy.subject, policy, isNew: false })}
                      >
                        편집
                      </Button>
                      <DeleteButton label={`${policy.applicationName ?? policy.subject} 설정 삭제`} disabled={remove.isPending} onClick={() => setRemoving(policy)} />
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
        )}
      </section>

      {unpoliced.length ? (
        <section className="flex flex-col gap-4">
          <SectionHeading title="기본값을 쓰는 앱" description="따로 정하지 않아 서버의 기본값대로 보내요." />
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>앱</TableHead>
                <TableHead>지금 보내는 정보</TableHead>
                <TableHead className="w-24 bg-background sm:sticky sm:right-0" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {unpoliced.map((app) => (
                <TableRow key={app.subject}>
                  <TableCell className="font-medium text-ink">{app.applicationName}</TableCell>
                  <TableCell className="whitespace-normal">
                    <KindBadges kinds={app.defaults} variant="outline" />
                  </TableCell>
                  <TableCell className="bg-background text-right sm:sticky sm:right-0">
                    <Button variant="outline" size="sm" onClick={() => setEditing({ subject: app.subject, name: app.applicationName, policy: app.defaults, isNew: true })}>
                      따로 정하기
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </section>
      ) : null}

      {editing ? <PolicyDialog key={editing.subject} editing={editing} onClose={() => setEditing(null)} onSaved={refresh} /> : null}
      <ConfirmDialog
        open={removing !== null}
        title={`${removing?.applicationName ?? '이 앱'}의 설정을 지울까요?`}
        description="지우면 서버의 기본값을 써서, 앱에 보내는 정보가 바뀔 수 있어요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onCancel={() => setRemoving(null)}
        onConfirm={() => removing && remove.mutate(removing)}
      />
    </div>
  )
}

function PolicyDialog({ editing, onClose, onSaved }: { editing: Editing; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [flags, setFlags] = useState(editing.policy)
  // What a token says about organizations is a question only where there are some, or where it is on already.
  const { can } = useAdminAccess()
  const organizations = useQuery({ ...accountsQuery, enabled: can('GET', '/api/admin/accounts') })
  const kinds = KINDS.filter(({ key }) => !key.startsWith('allowAccount') || editing.policy[key] || organizations.data?.accounts.length)
  const [limited, setLimited] = useState(editing.policy.attributeAllowlist !== null)
  const [allowlist, setAllowlist] = useState((editing.policy.attributeAllowlist ?? []).join('\n'))
  const [failure, setFailure] = useState<string | null>(null)

  const save = useMutation({
    mutationFn: (attributeAllowlist: string[] | null) =>
      apiFetch(`/api/admin/claim-release-policies/${encodeURIComponent(editing.subject)}`, {
        method: 'PUT',
        body: JSON.stringify({
          allowAccountClaims: flags.allowAccountClaims,
          allowUserAttributes: flags.allowUserAttributes,
          allowAccountAttributes: flags.allowAccountAttributes,
          allowGroupAttributes: flags.allowGroupAttributes,
          attributeAllowlist,
        }),
      }),
    onSuccess: async () => {
      toast.success('보낼 정보를 저장했어요.')
      await onSaved()
      onClose()
    },
    onError: (error) => setFailure(serverText(error, '저장하지 못했어요. 잠시 뒤에 다시 시도하세요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareAllowlist(limited, allowlist)
    setFailure(prepared.error)
    if (prepared.error === null) save.mutate(prepared.body)
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{editing.name}에 보낼 정보</DialogTitle>
          <DialogDescription>{editing.isNew ? '저장하면 이 앱에는 기본값 대신 이 설정을 써요.' : '다음 로그인이나 토큰 갱신부터 적용돼요.'}</DialogDescription>
        </DialogHeader>
        <form id="claim-form" noValidate onSubmit={submit}>
          <FieldGroup>
            {kinds.map((kind) => (
              <Field key={kind.key} orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor={`claim-${kind.key}`}>{kind.label}</FieldLabel>
                  <FieldDescription>{kind.description}</FieldDescription>
                </FieldContent>
                <Switch id={`claim-${kind.key}`} checked={flags[kind.key]} onCheckedChange={(on) => setFlags({ ...flags, [kind.key]: on })} />
              </Field>
            ))}
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="claim-limited">정한 속성만 보내기</FieldLabel>
                <FieldDescription>끄면 허용한 종류의 속성을 모두 보내요.</FieldDescription>
              </FieldContent>
              <Switch id="claim-limited" checked={limited} onCheckedChange={setLimited} />
            </Field>
            {limited ? (
              <Field>
                <FieldLabel htmlFor="claim-allowlist">보낼 속성 이름</FieldLabel>
                <Textarea
                  id="claim-allowlist"
                  rows={4}
                  spellCheck={false}
                  placeholder={'department\nemployee_id'}
                  value={allowlist}
                  onChange={(event) => setAllowlist(event.target.value)}
                />
                <FieldDescription>한 줄에 하나씩 적으세요. 비워 두면 속성을 하나도 보내지 않아요.</FieldDescription>
              </Field>
            ) : null}
          </FieldGroup>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="claim-form" disabled={save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
