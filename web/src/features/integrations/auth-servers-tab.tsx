import { useMutation, useQuery } from '@tanstack/react-query'
import { KeyRoundIcon, Link2Icon, ShieldCheckIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Table, TableBody, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { AuthServerDialog, type AuthServer } from './auth-server-dialog'
import { AccessRulesDialog } from './auth-server-rules'
import { ActionsHead, AddButton, NameCell, RowControls, TextCell } from './connection-parts'
import { durationText, errorText } from './connection-rules'
import { ConnectDialog, ListState, SectionHeading } from './hub-parts'
import { useItemActions } from './use-connections'

const serversPath = '/api/admin/authorization-servers'
const serversKey = ['admin', 'integrations', 'authorization-servers'] as const
const serverPath = (server: AuthServer) => `${serversPath}/${encodeURIComponent(server.slug)}`

/** Token servers for the company's own APIs, each with its own audiences, scopes, keys and rules. */
export function AuthServersTab() {
  const query = useQuery({ queryKey: serversKey, queryFn: () => apiFetch<{ servers: AuthServer[] }>(serversPath) })
  const servers = query.data?.servers ?? []
  const [editing, setEditing] = useState<AuthServer | 'new' | null>(null)
  const [addresses, setAddresses] = useState<AuthServer | null>(null)
  const [rules, setRules] = useState<AuthServer | null>(null)
  const [rotating, setRotating] = useState<AuthServer | null>(null)
  const actions = useItemActions<AuthServer>({ object: '인가 서버를', path: serverPath, refresh: [serversKey] })
  const rotate = useMutation({
    mutationFn: (server: AuthServer) => apiFetch(`${serverPath(server)}/rotate-key`, { method: 'POST' }),
    onSuccess: () => toast.success('서명 키를 교체했어요.'),
    onError: (error) => toast.error(errorText(error, '서명 키를 교체하지 못했어요. 다시 시도해 주세요.')),
    onSettled: () => {
      setRotating(null)
      return actions.reload()
    },
  })
  const add = <AddButton onClick={() => setEditing('new')}>인가 서버 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="API 인가 서버 (OAuth)"
          description="회사 API가 받을 토큰을 발급해요. API마다 토큰의 대상과 권한 범위, 토큰을 받을 수 있는 앱을 따로 정할 수 있어요."
          action={servers.length ? add : null}
        />
        <ListState
          query={query}
          failed="인가 서버 목록을 불러오지 못했어요."
          empty={servers.length === 0}
          emptyTitle="추가한 인가 서버가 없어요"
          emptyDescription="인가 서버를 추가하면 회사 API만을 위한 토큰을 발급할 수 있어요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>인가 서버</TableHead>
                <TableHead>토큰 대상</TableHead>
                <TableHead>유효 시간</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {servers.map((server) => (
                <TableRow key={server.id}>
                  <NameCell name={server.name} enabled={server.enabled} detail={server.slug} />
                  <TextCell mono title={server.audiences.join('\n')}>{server.audiences.join(', ')}</TextCell>
                  <TextCell>{durationText(server.accessTokenTtlSeconds)}</TextCell>
                  <RowControls
                    name={server.name}
                    enabled={server.enabled}
                    pending={actions.pending}
                    onToggle={(enabled) => actions.toggle(server, enabled)}
                    onEdit={() => setEditing(server)}
                    onDelete={() => actions.askDelete(server)}
                    menu={[
                      { label: '접근 정책', icon: <ShieldCheckIcon />, onSelect: () => setRules(server) },
                      { label: '연결 주소', icon: <Link2Icon />, onSelect: () => setAddresses(server) },
                      { label: '서명 키 교체', icon: <KeyRoundIcon />, onSelect: () => setRotating(server) },
                    ]}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <AuthServerDialog
          existing={editing === 'new' ? undefined : editing}
          taken={servers.map((server) => server.slug)}
          onClose={() => setEditing(null)}
          onSaved={async (server) => {
            await actions.reload()
            setEditing(null)
            // Without a rule a new server gives nobody a token, so that is the next thing to set.
            if (editing === 'new') setRules(server)
          }}
        />
      ) : null}
      {rules ? <AccessRulesDialog server={rules} path={serverPath(rules)} onClose={() => setRules(null)} /> : null}
      {addresses ? (
        <ConnectDialog
          title={`${addresses.name} 연결 주소`}
          description="앱과 API에 넣는 주소예요."
          fields={[
            { label: '발급자 주소 (Issuer)', value: addresses.issuer, hint: 'API는 토큰의 iss 값이 이 주소인지 확인해요.' },
            { label: '설정 주소 (Discovery)', value: addresses.discoveryUrl, hint: '이 주소를 지원하는 라이브러리는 나머지 값을 스스로 찾아요.' },
            { label: '토큰 주소', value: addresses.tokenUrl, hint: '앱이 토큰을 받아 가는 주소예요.' },
            { label: '공개 키 주소 (JWKS)', value: addresses.jwksUrl, hint: 'API가 토큰의 서명을 확인할 때 써요.' },
          ]}
          onClose={() => setAddresses(null)}
        />
      ) : null}
      {rotating ? (
        <ConfirmDialog
          open
          title={`${rotating.name}의 서명 키를 교체할까요?`}
          description="지금부터 발급하는 토큰은 새 키로 서명해요. 이전 키는 하나까지만 남겨 두기 때문에, 곧바로 한 번 더 교체하면 그 전에 발급한 토큰을 쓸 수 없게 돼요."
          details={[{ label: '발급자 주소', value: rotating.issuer }]}
          confirmLabel="교체"
          pending={rotate.isPending}
          onCancel={() => setRotating(null)}
          onConfirm={() => rotate.mutate(rotating)}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 인가 서버를 삭제할까요?`}
          description="설정과 접근 정책, 서명 키가 지워져요. 이미 발급한 토큰도 API에서 확인할 수 없게 돼요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}
