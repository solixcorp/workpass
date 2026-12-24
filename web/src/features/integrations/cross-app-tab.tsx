import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Table, TableBody, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { usePeople } from '@/features/admin/people-data'
import type { PickedPerson } from '@/features/audit/person-picker'
import { apiFetch } from '@/lib/api'
import {
  ActionsHead, AddButton, AddressBlock, AreaField, ChoiceOrTextField, FormDialog, NameCell, PersonField, RowControls, SwitchField, TextCell, TextField,
} from './connection-parts'
import { crossAppBody, type CrossAppDraft } from './connection-rules'
import { ListState, SectionHeading, SetupFold } from './hub-parts'
import { oidcAppsQuery, useFormSave, useItemActions } from './use-connections'

type CrossAppGrant = {
  id: string
  name: string
  clientId: string
  issuer: string
  publicKeyJwk: JsonWebKey
  allowedResources: string[]
  allowedScopes: string[]
  allowUserDelegation: boolean
  allowedSubject: string | null
  ttlSeconds: number
  enabled: boolean
}

const grantsPath = '/api/admin/cross-app-grants'
const grantsKey = ['admin', 'integrations', 'cross-app-grants'] as const
const grantPath = (grant: CrossAppGrant) => `${grantsPath}/${encodeURIComponent(grant.id)}`

/** Apps and agents that sign their own request (JWT bearer) and get a token for another app's API. */
export function CrossAppTab() {
  const query = useQuery({ queryKey: grantsKey, queryFn: () => apiFetch<{ grants: CrossAppGrant[] }>(grantsPath) })
  const grants = query.data?.grants ?? []
  const apps = useQuery(oidcAppsQuery)
  const appName = (clientId: string) => apps.data?.find((app) => app.clientId === clientId)?.name ?? clientId
  const [editing, setEditing] = useState<CrossAppGrant | 'new' | null>(null)
  const actions = useItemActions<CrossAppGrant>({ object: '위임을', path: grantPath, refresh: [grantsKey] })
  const add = <AddButton onClick={() => setEditing('new')}>위임 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="앱 간 위임 (ID-JAG)"
          description="앱이나 AI 에이전트가 자기 키로 서명한 요청(JWT)을 보내면, 여기서 허용한 API의 토큰을 줘요. 사용자를 대신하게 할 수도 있어요."
          action={grants.length ? add : null}
        />
        <ListState
          query={query}
          failed="위임 목록을 불러오지 못했어요."
          empty={grants.length === 0}
          emptyTitle="허용한 위임이 없어요"
          emptyDescription="위임을 추가하면 고른 앱이 다른 앱의 API 토큰을 받을 수 있어요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>위임</TableHead>
                <TableHead>접근할 API</TableHead>
                <TableHead>사용자 대신하기</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {grants.map((grant) => (
                <TableRow key={grant.id}>
                  <NameCell name={grant.name} enabled={grant.enabled} detail={appName(grant.clientId)} />
                  <TextCell mono title={grant.allowedResources.join('\n')}>{grant.allowedResources.join(', ')}</TextCell>
                  <TextCell>{grant.allowUserDelegation ? (grant.allowedSubject ? '한 사람만' : '허용') : '안 함'}</TextCell>
                  <RowControls
                    name={grant.name}
                    enabled={grant.enabled}
                    pending={actions.pending}
                    onToggle={(enabled) => actions.toggle(grant, enabled)}
                    onEdit={() => setEditing(grant)}
                    onDelete={() => actions.askDelete(grant)}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
        <SetupFold title="앱에 알려 줄 주소" open={grants.length > 0}>
          <AddressBlock
            items={[
              { label: '토큰 주소', value: `${window.location.origin}/api/oauth2/jwt-bearer/token`, hint: '앱이 서명한 요청을 보내는 주소예요.' },
              { label: '공개 키 주소 (JWKS)', value: `${window.location.origin}/api/oauth2/jwt-bearer/jwks`, hint: 'API가 받은 토큰의 서명을 확인할 때 써요.' },
            ]}
          />
        </SetupFold>
      </section>

      {editing ? (
        <GrantDialog
          existing={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            await actions.reload()
            setEditing(null)
          }}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 위임을 삭제할까요?`}
          description="이 앱은 새 토큰을 받을 수 없게 돼요. 이미 받은 토큰은 유효 시간이 끝날 때까지 쓸 수 있어요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

const KNOWN = { invalid_request: '위임을 저장하지 못했어요. 공개 키가 올바른지, 입력한 값이 맞는지 다시 확인해 주세요.' }

function GrantDialog({ existing, onClose, onSaved }: { existing?: CrossAppGrant; onClose: () => void; onSaved: () => unknown }) {
  const apps = useQuery(oidcAppsQuery)
  const [draft, setDraft] = useState<CrossAppDraft>({
    name: existing?.name ?? '',
    clientId: existing?.clientId ?? '',
    issuer: existing?.issuer ?? '',
    publicKey: existing ? JSON.stringify(existing.publicKeyJwk, null, 2) : '',
    resources: existing?.allowedResources.join('\n') ?? '',
    scopes: existing?.allowedScopes.join(' ') ?? '',
    delegation: existing?.allowUserDelegation ?? false,
    subject: existing?.allowedSubject ?? null,
    ttl: String(existing?.ttlSeconds ?? 900),
  })
  const [picked, setPicked] = useState<PickedPerson | null>(null)
  // The grant only stores the id; the name comes from the account, when it still exists.
  const { people, pending: naming } = usePeople(draft.subject && !picked ? [draft.subject] : [])
  const stored = draft.subject ? people.get(draft.subject) : undefined
  const person = draft.subject
    ? (picked ?? { id: draft.subject, name: stored?.name ?? (naming ? '불러오는 중…' : '삭제된 사용자'), email: stored?.email ?? draft.subject })
    : null
  const change = (fields: Partial<CrossAppDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const save = useFormSave({
    path: existing ? grantPath(existing) : grantsPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '위임을 저장했어요.' : '위임을 추가했어요.',
    fallback: '위임을 저장하지 못했어요. 다시 시도해 주세요.',
    known: KNOWN,
    onSaved,
  })
  const { failure } = save

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '위임 추가'}
      description={existing ? '저장하면 다음 요청부터 적용돼요.' : '토큰을 받을 앱과 접근할 API를 정해요. 추가하면 바로 켜져요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(crossAppBody(draft))}
      onClose={onClose}
    >
      <TextField id="cross-app-name" label="이름" failure={failure} maxLength={200} placeholder="업무 비서 → 문서함" value={draft.name} onChange={(name) => change({ name })} />
      <ChoiceOrTextField
        id="cross-app-client"
        label="토큰을 요청할 앱"
        description={apps.isError ? '앱 목록을 불러오지 못했어요. 클라이언트 ID를 직접 입력해 주세요.' : undefined}
        failure={failure}
        loading={apps.isPending}
        value={draft.clientId}
        options={(apps.data ?? []).map((app) => ({ value: app.clientId, label: app.name }))}
        placeholder="앱 고르기"
        ownLabel="클라이언트 ID 직접 입력"
        ownPlaceholder="agent-client"
        onChange={(clientId) => change({ clientId })}
      />
      <TextField
        id="cross-app-issuer"
        label="요청의 발급자 (iss)"
        description="앱이 서명한 JWT의 iss 값과 똑같아야 해요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder="https://agent.example.com"
        value={draft.issuer}
        onChange={(issuer) => change({ issuer })}
      />
      <AreaField
        id="cross-app-key"
        label="앱의 공개 키 (JWK)"
        description="서명을 확인할 키예요. ES256이나 RS256 공개 키 하나를 JSON으로 넣어 주세요."
        failure={failure}
        rows={5}
        className="font-mono text-xs"
        placeholder={'{ "kty": "EC", "crv": "P-256", "alg": "ES256", … }'}
        value={draft.publicKey}
        onChange={(publicKey) => change({ publicKey })}
      />
      <AreaField
        id="cross-app-resources"
        label="접근할 API (Resource)"
        description="API의 주소나 이름을 한 줄에 하나씩 넣어 주세요. 토큰의 aud 값이 돼요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder="https://files.example.com"
        value={draft.resources}
        onChange={(resources) => change({ resources })}
      />
      <AreaField
        id="cross-app-scopes"
        label="허용할 범위 (Scope)"
        description="띄어쓰기로 구분해요. 비워 두면 범위 없는 토큰만 받을 수 있어요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder="files:read files:write"
        value={draft.scopes}
        onChange={(scopes) => change({ scopes })}
      />
      <SwitchField
        id="cross-app-delegation"
        label="사용자 대신하기 허용"
        description="켜면 앱이 JWT의 sub에 사용자 ID를 넣어 그 사용자로 토큰을 받을 수 있어요. 앱을 쓸 수 있는 사용자만 되고, 관리자는 안 돼요."
        checked={draft.delegation}
        onChange={(delegation) => change({ delegation })}
      />
      {draft.delegation ? (
        <PersonField
          id="cross-app-subject"
          label="한 사람만 허용 (선택)"
          description="고르지 않으면 앱을 쓸 수 있는 사용자 모두를 대신할 수 있어요."
          failure={failure}
          value={person}
          onChange={(next) => {
            setPicked(next)
            change({ subject: next?.id ?? null })
          }}
        />
      ) : null}
      <TextField
        id="cross-app-ttl"
        label="토큰 유효 시간 (초)"
        description="900은 15분이에요. 43200(12시간)까지 쓸 수 있어요."
        failure={failure}
        inputMode="numeric"
        value={draft.ttl}
        onChange={(ttl) => change({ ttl })}
      />
    </FormDialog>
  )
}
