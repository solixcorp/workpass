import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { apiFetch } from '@/lib/api'
import type { AuthServer } from './auth-server-dialog'
import { AddButton, AreaField, CheckListField, FormDialog, GroupsField, TextField } from './connection-parts'
import { accessRuleBody, errorText, splitWords, type AccessRuleDraft, type TokenGrant } from './connection-rules'
import { DeleteButton, ListState } from './hub-parts'
import { allGroupsQuery, oidcAppsQuery, useFieldMessage, useFormSave } from './use-connections'

type AccessRule = { id: string; name: string; enabled: boolean; allowedClientIds: string[]; allowedGroupIds: string[]; allowedGrants: TokenGrant[] }

const GRANTS: Record<TokenGrant, { label: string; hint: string }> = {
  authorization_code: { label: '사용자가 로그인한 앱', hint: '로그인한 사용자를 대신해 토큰을 받아요. 인증 코드(PKCE) 방식이에요.' },
  client_credentials: { label: '서버끼리', hint: '사용자 없이 앱의 비밀키로 토큰을 받아요. client_credentials 방식이에요.' },
}

/** Which apps get a token from this server, for whom. Rules are added and removed, never changed. */
export function AccessRulesDialog({ server, path, onClose }: { server: AuthServer; path: string; onClose: () => void }) {
  const queryClient = useQueryClient()
  const key = ['admin', 'integrations', 'authorization-servers', server.slug]
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ policies: AccessRule[] }>(path) })
  const rules = query.data?.policies ?? []
  const groups = useQuery(allGroupsQuery)
  const apps = useQuery(oidcAppsQuery)
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<AccessRule | null>(null)
  const reload = () => queryClient.invalidateQueries({ queryKey: key })
  const remove = useMutation({
    mutationFn: (rule: AccessRule) => apiFetch(`${path}/policies/${encodeURIComponent(rule.id)}`, { method: 'DELETE' }),
    onSuccess: () => toast.success('접근 정책을 삭제했어요.'),
    onError: (error) => toast.error(errorText(error, '접근 정책을 삭제하지 못했어요. 다시 시도해 주세요.')),
    onSettled: () => {
      setRemoving(null)
      return reload()
    },
  })

  if (adding) {
    return (
      <AccessRuleForm
        path={path}
        onClose={() => setAdding(false)}
        onSaved={async () => {
          await reload()
          setAdding(false)
        }}
      />
    )
  }

  const appName = (id: string) => apps.data?.find((app) => app.clientId === id)?.name ?? id
  const groupName = (id: string) => groups.data?.find((group) => group.id === id)?.name ?? (groups.isSuccess ? '삭제된 그룹' : id)
  const add = <AddButton onClick={() => setAdding(true)}>접근 정책 추가</AddButton>

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{server.name} 접근 정책</DialogTitle>
          <DialogDescription>정책 중 하나라도 맞으면 토큰을 발급해요. 고치려면 새로 추가하고 이전 정책을 삭제해 주세요.</DialogDescription>
        </DialogHeader>
        <ListState
          query={query}
          failed="접근 정책을 불러오지 못했어요."
          empty={rules.length === 0}
          emptyTitle="아직 토큰을 받을 수 있는 앱이 없어요"
          emptyDescription="정책을 추가하면 고른 앱이 이 인가 서버에서 토큰을 받을 수 있어요."
          emptyAction={add}
        >
          <ul className="flex flex-col divide-y rounded-lg border">
            {rules.map((rule) => (
              <li key={rule.id} className="flex items-start justify-between gap-3 px-4 py-3">
                <div className="flex min-w-0 flex-col gap-1 text-[13px] break-words text-ink-2">
                  <span className="text-sm font-medium text-ink">{rule.name}</span>
                  <span>앱: {rule.allowedClientIds.map(appName).join(', ') || '없음'}</span>
                  <span>방식: {rule.allowedGrants.map((grant) => GRANTS[grant].label).join(', ')}</span>
                  <span>그룹: {rule.allowedGroupIds.map(groupName).join(', ') || '제한 없음'}</span>
                </div>
                <DeleteButton label={`${rule.name} 삭제`} disabled={remove.isPending} onClick={() => setRemoving(rule)} />
              </li>
            ))}
          </ul>
          <div>{add}</div>
        </ListState>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>닫기</Button>
        </DialogFooter>
        {removing ? (
          <ConfirmDialog
            open
            title={`${removing.name} 정책을 삭제할까요?`}
            description="이 정책으로만 허용된 앱은 새 토큰을 받을 수 없게 돼요."
            confirmLabel="삭제"
            pending={remove.isPending}
            onCancel={() => setRemoving(null)}
            onConfirm={() => remove.mutate(removing)}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

function AccessRuleForm({ path, onClose, onSaved }: { path: string; onClose: () => void; onSaved: () => unknown }) {
  const apps = useQuery(oidcAppsQuery)
  const [draft, setDraft] = useState<AccessRuleDraft>({ name: '', clientIds: [], groupIds: [], grants: ['authorization_code'] })
  const [others, setOthers] = useState('')
  const change = (fields: Partial<AccessRuleDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const save = useFormSave({
    path: `${path}/policies`,
    method: 'POST',
    done: '접근 정책을 추가했어요.',
    fallback: '접근 정책을 추가하지 못했어요. 다시 시도해 주세요.',
    onSaved,
  })
  const { failure } = save
  const grantsProblem = useFieldMessage(failure, 'cas-policy-grants', draft.grants)

  return (
    <FormDialog
      title="접근 정책 추가"
      description="토큰을 받을 앱과 조건을 정해요."
      pending={save.pending}
      failure={failure}
      submitLabel="추가"
      onSubmit={() => save.submit(accessRuleBody({ ...draft, clientIds: [...new Set([...draft.clientIds, ...splitWords(others)])] }))}
      onClose={onClose}
    >
      <TextField id="cas-policy-name" label="이름" failure={failure} maxLength={128} placeholder="결제팀 앱" value={draft.name} onChange={(name) => change({ name })} />
      <CheckListField
        id="cas-policy-clients"
        label="토큰을 받을 앱"
        failure={failure}
        options={(apps.data ?? []).map((app) => ({ id: app.clientId, name: app.name }))}
        selected={draft.clientIds}
        onChange={(clientIds) => change({ clientIds })}
        query={apps}
        loadFailure="앱 목록을 불러오지 못했어요."
        empty="OIDC로 연결한 앱이 없어요. 아래에 클라이언트 ID를 직접 넣어 주세요."
        missing="목록에 없는 앱"
      />
      <AreaField
        id="cas-policy-others"
        label="다른 클라이언트 ID (선택)"
        description="앱 목록에 없는 클라이언트는 ID를 직접 넣어 주세요."
        failure={failure}
        rows={1}
        className="font-mono text-[13px]"
        value={others}
        onChange={setOthers}
      />
      <FieldSet id="cas-policy-grants" tabIndex={-1} className="gap-3 outline-none">
        <FieldLegend variant="label">허용할 방식</FieldLegend>
        {(Object.keys(GRANTS) as TokenGrant[]).map((grant) => (
          <Field key={grant} orientation="horizontal">
            <Checkbox
              id={`cas-grant-${grant}`}
              checked={draft.grants.includes(grant)}
              onCheckedChange={(on) => change({ grants: on === true ? [...draft.grants, grant] : draft.grants.filter((value) => value !== grant) })}
            />
            <FieldContent>
              <FieldLabel htmlFor={`cas-grant-${grant}`}>{GRANTS[grant].label}</FieldLabel>
              <FieldDescription>{GRANTS[grant].hint}</FieldDescription>
            </FieldContent>
          </Field>
        ))}
        {grantsProblem ? <FieldError>{grantsProblem}</FieldError> : null}
      </FieldSet>
      <GroupsField
        id="cas-policy-groups"
        label="사용자 그룹 (선택)"
        description="고르면 그중 한 그룹에 속한 사용자만 토큰을 받아요. 비워 두면 로그인할 수 있는 사용자 모두 받아요. 앱을 누구에게 할당했는지는 확인하지 않아요."
        failure={failure}
        selected={draft.groupIds}
        onChange={(groupIds) => change({ groupIds })}
      />
    </FormDialog>
  )
}
