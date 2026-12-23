import { useMutation, useQuery } from '@tanstack/react-query'
import { KeyRoundIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ActionsHead, AddButton, AreaField, ChoiceField, FormDialog, NameCell, NameFields, RowControls, SwitchField, TextCell } from './connection-parts'
import { connectorBody, errorText, syncSummaryText, type ConnectorDraft } from './connection-rules'
import { ConnectDialog, ListState, SectionHeading } from './hub-parts'
import { RadiusSection } from './radius-section'
import { useFormSave, useItemActions } from './use-connections'

/** The rows come as they are stored: lists as JSON text, switches as 0 and 1. */
type Connector = {
  id: string
  slug: string
  name: string
  kind: ConnectorDraft['kind']
  allowed_domains: string
  sync_groups: number
  enabled: number
  last_heartbeat_at: string | null
  last_sync_at: string | null
  last_sync_summary: string | null
}

const connectorsPath = '/api/admin/directory-connectors'
const connectorsKey = ['admin', 'integrations', 'directory-connectors'] as const
const connectorPath = (connector: Connector) => `${connectorsPath}/${encodeURIComponent(connector.slug)}`
const KINDS = [
  { value: 'active_directory', label: 'Active Directory' },
  { value: 'openldap', label: 'OpenLDAP' },
] as const

function domainsOf(connector: Connector): string[] {
  try {
    const value: unknown = JSON.parse(connector.allowed_domains)
    return Array.isArray(value) ? value.filter((domain): domain is string => typeof domain === 'string') : []
  } catch {
    return []
  }
}

/** The company directory and the network gear that ask this system who somebody is. */
export function DirectoryRadiusTab() {
  return (
    <div className="flex flex-col gap-10">
      <DirectorySection />
      <RadiusSection />
    </div>
  )
}

function DirectorySection() {
  const query = useQuery({ queryKey: connectorsKey, queryFn: () => apiFetch<{ connectors: Connector[] }>(connectorsPath) })
  const connectors = query.data?.connectors ?? []
  const [editing, setEditing] = useState<Connector | 'new' | null>(null)
  const [rotating, setRotating] = useState<Connector | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const actions = useItemActions<Connector>({ object: '디렉터리를', path: connectorPath, refresh: [connectorsKey] })
  const rotate = useMutation({
    mutationFn: (connector: Connector) => apiFetch<{ agentToken: string }>(`${connectorPath(connector)}/rotate-token`, { method: 'POST' }),
    onSuccess: ({ agentToken }) => setToken(agentToken),
    onError: (error) => toast.error(errorText(error, '토큰을 다시 발급하지 못했어요. 다시 시도해 주세요.')),
    onSettled: () => setRotating(null),
  })
  const add = <AddButton onClick={() => setEditing('new')}>디렉터리 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          title="사내 디렉터리 (AD · LDAP)"
          description="사내에서 실행하는 에이전트가 디렉터리의 사용자와 그룹을 이 시스템으로 보내요. 디렉터리 비밀번호는 옮기지 않아요."
          action={connectors.length ? add : null}
        />
        <ListState
          query={query}
          failed="디렉터리 목록을 불러오지 못했어요."
          empty={connectors.length === 0}
          emptyTitle="연결한 디렉터리가 없어요"
          emptyDescription="디렉터리를 추가하면 에이전트에 넣을 토큰을 받을 수 있어요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>디렉터리</TableHead>
                <TableHead>종류</TableHead>
                <TableHead>마지막 동기화</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {connectors.map((connector) => (
                <TableRow key={connector.id}>
                  <NameCell name={connector.name} enabled={connector.enabled === 1} detail={connector.slug} />
                  <TextCell>{KINDS.find((kind) => kind.value === connector.kind)?.label}</TextCell>
                  <LastSync connector={connector} />
                  <RowControls
                    name={connector.name}
                    enabled={connector.enabled === 1}
                    pending={actions.pending}
                    onToggle={(enabled) => actions.toggle(connector, enabled)}
                    onEdit={() => setEditing(connector)}
                    onDelete={() => actions.askDelete(connector)}
                    menu={[{ label: '에이전트 토큰 다시 발급', icon: <KeyRoundIcon />, onSelect: () => setRotating(connector) }]}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <ConnectorDialog
          existing={editing === 'new' ? undefined : editing}
          taken={connectors.map((connector) => connector.slug)}
          onClose={() => setEditing(null)}
          onSaved={async ({ agentToken }) => {
            await actions.reload()
            setEditing(null)
            if (agentToken) setToken(agentToken)
          }}
        />
      ) : null}
      {rotating ? (
        <ConfirmDialog
          open
          title={`${rotating.name}의 에이전트 토큰을 다시 발급할까요?`}
          description="지금 쓰는 토큰은 바로 못 쓰게 돼요. 에이전트에 새 토큰을 넣을 때까지 동기화가 멈춰요."
          confirmLabel="다시 발급"
          pending={rotate.isPending}
          onCancel={() => setRotating(null)}
          onConfirm={() => rotate.mutate(rotating)}
        />
      ) : null}
      {token ? (
        <ConnectDialog
          once
          title="에이전트 토큰을 저장해 주세요"
          description="이 창을 닫으면 토큰을 다시 볼 수 없어요. 잃어버리면 다시 발급해야 해요."
          fields={[
            { label: '에이전트 토큰', value: token, hint: '에이전트의 DIRECTORY_AGENT_TOKEN 환경 변수에 넣어 주세요.' },
            { label: '서버 주소', value: window.location.origin, hint: '에이전트를 실행할 때 LDIF 파일 이름 뒤에 넣어 주세요.' },
          ]}
          onClose={() => setToken(null)}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 디렉터리를 삭제할까요?`}
          description="에이전트 토큰과 디렉터리 사용자의 연결 정보가 지워져요. 이미 만든 사용자 계정은 그대로 남아요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

function LastSync({ connector }: { connector: Connector }) {
  const seen = connector.last_heartbeat_at
  if (!connector.last_sync_at && !seen) return <TextCell>아직 없어요</TextCell>
  return (
    <TableCell className="text-ink-2">
      <div className="flex max-w-64 flex-col">
        <span className="tabular-nums">{connector.last_sync_at ? formatDateTime(connector.last_sync_at) : '아직 없어요'}</span>
        <span className="truncate text-xs text-ink-3" title={syncSummaryText(connector.last_sync_summary) ?? undefined}>
          {syncSummaryText(connector.last_sync_summary) ?? (seen ? `에이전트 연결 ${formatDateTime(seen)}` : null)}
        </span>
      </div>
    </TableCell>
  )
}

function ConnectorDialog({
  existing,
  taken,
  onClose,
  onSaved,
}: {
  existing?: Connector
  taken: string[]
  onClose: () => void
  onSaved: (result: { agentToken?: string }) => unknown
}) {
  const [draft, setDraft] = useState<ConnectorDraft>({
    name: existing?.name ?? '',
    slug: existing?.slug ?? '',
    kind: existing?.kind ?? 'active_directory',
    domains: existing ? domainsOf(existing).join(', ') : '',
    syncGroups: existing ? existing.sync_groups === 1 : true,
  })
  const change = (fields: Partial<ConnectorDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const save = useFormSave<{ agentToken?: string }>({
    path: existing ? connectorPath(existing) : connectorsPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '디렉터리를 저장했어요.' : '디렉터리를 추가했어요.',
    fallback: '디렉터리를 저장하지 못했어요. 다시 시도해 주세요.',
    known: { 'Invalid connector': '디렉터리를 저장하지 못했어요. 입력한 값을 다시 확인해 주세요.' },
    onSaved,
  })
  const { failure } = save

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '디렉터리 추가'}
      description={existing ? '저장하면 다음 동기화부터 적용돼요.' : '추가하면 바로 켜지고, 에이전트에 넣을 토큰을 한 번 보여 드려요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(connectorBody(draft, !!existing, taken))}
      onClose={onClose}
    >
      <NameFields
        prefix="dir"
        name={draft.name}
        slug={draft.slug}
        editing={!!existing}
        slugHint="감사 로그와 설정에서 이 디렉터리를 가리키는 이름이에요. 만든 뒤에는 바꿀 수 없어요."
        placeholder="본사 AD"
        slugPlaceholder="hq-ad"
        failure={failure}
        onChange={change}
      />
      <ChoiceField
        id="dir-kind"
        label="종류"
        description={existing ? '만든 뒤에는 바꿀 수 없어요.' : undefined}
        failure={failure}
        value={draft.kind}
        options={KINDS}
        disabled={!!existing}
        onChange={(kind) => change({ kind })}
      />
      <AreaField
        id="dir-domains"
        label="이메일 도메인"
        description="다른 도메인의 사용자가 섞여 있으면 그 묶음은 받지 않아요. 비워 두면 제한하지 않아요."
        failure={failure}
        placeholder="example.com"
        value={draft.domains}
        onChange={(domains) => change({ domains })}
      />
      <SwitchField
        id="dir-groups"
        label="그룹도 동기화"
        description="디렉터리의 그룹과 구성원을 이 시스템의 그룹으로 옮겨요."
        checked={draft.syncGroups}
        onChange={(syncGroups) => change({ syncGroups })}
      />
    </FormDialog>
  )
}
