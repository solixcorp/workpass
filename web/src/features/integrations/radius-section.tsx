import { useQuery } from '@tanstack/react-query'
import { TriangleAlertIcon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ActionsHead, AddButton, AreaField, FormDialog, GroupsField, NameCell, RowControls, SwitchField, TextCell, TextField } from './connection-parts'
import { radiusBody, type RadiusDraft } from './connection-rules'
import { ConnectDialog, ListState, SectionHeading } from './hub-parts'
import { allGroupsQuery, useFormSave, useItemActions } from './use-connections'

type RadiusClient = {
  id: string
  name: string
  nas_identifier: string
  allowedIps: string[]
  allowedGroupIds: string[]
  requireOtp: boolean
  enabled: boolean
  last_auth_at: string | null
}
type Issued = { nas: string; secret: string }

const clientsPath = '/api/admin/radius-clients'
const clientsKey = ['admin', 'integrations', 'radius-clients'] as const
const clientPath = (client: RadiusClient) => `${clientsPath}/${encodeURIComponent(client.id)}`

/** VPN and Wi-Fi gear that asks over RADIUS whether somebody may connect. */
export function RadiusSection() {
  const query = useQuery({ queryKey: clientsKey, queryFn: () => apiFetch<{ clients: RadiusClient[] }>(clientsPath) })
  const clients = query.data?.clients ?? []
  const groups = useQuery(allGroupsQuery)
  const [editing, setEditing] = useState<RadiusClient | 'new' | null>(null)
  const [issued, setIssued] = useState<Issued | null>(null)
  const actions = useItemActions<RadiusClient>({ object: '장비를', path: clientPath, refresh: [clientsKey] })
  const add = <AddButton onClick={() => setEditing('new')}>장비 추가</AddButton>
  const groupNames = (ids: string[]) => ids.map((id) => groups.data?.find((group) => group.id === id)?.name ?? (groups.isSuccess ? '삭제된 그룹' : '…')).join(', ')

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          title="VPN · Wi-Fi 로그인 (RADIUS)"
          description="VPN이나 Wi-Fi 장비에 접속할 때 이 시스템의 사용자와 인증 앱 코드로 확인해요."
          action={clients.length ? add : null}
        />
        <ListState
          query={query}
          failed="장비 목록을 불러오지 못했어요."
          empty={clients.length === 0}
          emptyTitle="등록한 장비가 없어요"
          emptyDescription="장비를 추가하면 RADIUS 에이전트에 넣을 비밀키를 받을 수 있어요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>장비</TableHead>
                <TableHead>사용할 수 있는 그룹</TableHead>
                <TableHead>인증 코드</TableHead>
                <TableHead>마지막 로그인</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {clients.map((client) => (
                <TableRow key={client.id}>
                  <NameCell name={client.name} enabled={client.enabled} detail={client.nas_identifier} />
                  <TextCell title={groupNames(client.allowedGroupIds)}>{groupNames(client.allowedGroupIds) || '모든 사용자'}</TextCell>
                  <TableCell>
                    <Badge variant={client.requireOtp ? 'outline' : 'warning'}>{client.requireOtp ? '확인해요' : '확인 안 함'}</Badge>
                  </TableCell>
                  <TextCell>{client.last_auth_at ? formatDateTime(client.last_auth_at) : '아직 없어요'}</TextCell>
                  <RowControls
                    name={client.name}
                    enabled={client.enabled}
                    pending={actions.pending}
                    onToggle={(enabled) => actions.toggle(client, enabled)}
                    onEdit={() => setEditing(client)}
                    onDelete={() => actions.askDelete(client)}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <RadiusDialog
          existing={editing === 'new' ? undefined : editing}
          taken={clients.filter((client) => client !== editing).map((client) => client.nas_identifier)}
          onClose={() => setEditing(null)}
          onSaved={async (next) => {
            await actions.reload()
            setEditing(null)
            if (next) setIssued(next)
          }}
        />
      ) : null}
      {issued ? (
        <ConnectDialog
          once
          title="RADIUS 에이전트 설정을 저장해 주세요"
          description="이 창을 닫으면 공유 비밀키를 다시 볼 수 없어요."
          fields={[
            { label: '공유 비밀키', value: issued.secret, hint: '에이전트의 RADIUS_SHARED_SECRET과 VPN·Wi-Fi 장비에 똑같이 넣어 주세요.' },
            { label: 'NAS 식별자', value: issued.nas, hint: '에이전트의 RADIUS_NAS_IDENTIFIER에 넣어 주세요.' },
            { label: '서버 주소', value: window.location.origin, hint: '에이전트의 RADIUS_GATEWAY_URL에 넣어 주세요.' },
          ]}
          onClose={() => setIssued(null)}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 장비를 삭제할까요?`}
          description="이 장비로 접속하는 사람은 이 시스템으로 로그인할 수 없게 돼요. 저장된 비밀키도 지워져요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

function RadiusDialog({
  existing,
  taken,
  onClose,
  onSaved,
}: {
  existing?: RadiusClient
  taken: string[]
  onClose: () => void
  onSaved: (issued: Issued | null) => unknown
}) {
  const [draft, setDraft] = useState<RadiusDraft>({
    name: existing?.name ?? '',
    nas: existing?.nas_identifier ?? '',
    secret: '',
    ips: existing?.allowedIps.join(', ') ?? '',
    groupIds: existing?.allowedGroupIds ?? [],
    requireOtp: existing?.requireOtp ?? true,
  })
  const change = (fields: Partial<RadiusDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const save = useFormSave<{ sharedSecret?: string }>({
    path: existing ? clientPath(existing) : clientsPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '장비를 저장했어요.' : '장비를 추가했어요.',
    fallback: '장비를 저장하지 못했어요. 다시 시도해 주세요.',
    known: { 'Invalid RADIUS client': '장비를 저장하지 못했어요. 입력한 값을 다시 확인해 주세요.' },
    onSaved: ({ sharedSecret }) => onSaved(sharedSecret ? { nas: draft.nas.trim(), secret: sharedSecret } : null),
  })
  const { failure } = save

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '장비 추가'}
      description={existing ? '저장하면 다음 로그인부터 적용돼요.' : '장비와 접속할 수 있는 사람을 정해요. 추가하면 바로 켜져요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(radiusBody(draft, taken))}
      onClose={onClose}
    >
      <TextField id="radius-name" label="이름" failure={failure} maxLength={128} placeholder="본사 VPN" value={draft.name} onChange={(name) => change({ name })} />
      <TextField
        id="radius-nas"
        label="NAS 식별자"
        description="RADIUS 에이전트가 자기를 밝히는 이름이에요. 장비마다 달라야 해요."
        failure={failure}
        maxLength={128}
        className="font-mono text-[13px]"
        placeholder="hq-vpn"
        value={draft.nas}
        onChange={(nas) => change({ nas })}
      />
      <TextField
        id="radius-secret"
        label="공유 비밀키"
        description={existing ? '저장되어 있어요. 바꿀 때만 새 값을 입력해 주세요. 16자 이상이에요.' : '비워 두면 안전한 값을 만들어서 한 번 보여 드려요. 직접 정하려면 16자 이상 입력해 주세요.'}
        failure={failure}
        type="password"
        autoComplete="new-password"
        maxLength={512}
        value={draft.secret}
        onChange={(secret) => change({ secret })}
      />
      <AreaField
        id="radius-ips"
        label="에이전트의 IP 주소 (선택)"
        description="RADIUS 에이전트가 인터넷으로 나올 때 쓰는 IP예요. 대역(10.0.0.0/24)은 쓸 수 없어요. 비워 두면 제한하지 않아요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder="203.0.113.10"
        value={draft.ips}
        onChange={(ips) => change({ ips })}
      />
      <GroupsField
        id="radius-groups"
        label="사용할 수 있는 그룹"
        description="고르지 않으면 모든 사용자가 접속할 수 있어요."
        failure={failure}
        selected={draft.groupIds}
        onChange={(groupIds) => change({ groupIds })}
      />
      <SwitchField
        id="radius-otp"
        label="인증 코드 확인"
        description="비밀번호 칸에 인증 앱이나 OTP 기기의 코드를 넣어야 접속할 수 있어요. 비밀번호는 확인하지 않아요."
        checked={draft.requireOtp}
        onChange={(requireOtp) => change({ requireOtp })}
      />
      {draft.requireOtp ? null : (
        <Alert variant="destructive">
          <TriangleAlertIcon />
          <AlertDescription>인증 코드를 끄면 이메일만 알아도 접속할 수 있어요. 장비가 다른 방법으로 사용자를 확인할 때만 꺼 주세요.</AlertDescription>
        </Alert>
      )}
    </FormDialog>
  )
}
