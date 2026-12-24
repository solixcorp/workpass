import { useQuery } from '@tanstack/react-query'
import { Link2Icon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { ActionsHead, AddButton, NameCell, RowControls, TextCell } from './connection-parts'
import { ConnectDialog, ListState, SectionHeading } from './hub-parts'
import { OidcProviderDialog } from './identity-provider-dialog'
import { KIND_LABELS, providerAddresses } from './sign-in-providers'
import type { ExternalIdentityProvider } from './types'
import { useItemActions } from './use-connections'

const providersPath = '/api/admin/identity-providers'
const providersKey = ['admin', 'integrations', 'identity-providers'] as const

/** Company accounts elsewhere (Google, Microsoft, Okta, any OIDC provider) that may sign in here. */
export function IdentityProvidersTab() {
  const query = useQuery({ queryKey: providersKey, queryFn: () => apiFetch<{ providers: ExternalIdentityProvider[] }>(providersPath) })
  const providers = query.data?.providers ?? []
  const [editing, setEditing] = useState<ExternalIdentityProvider | 'new' | null>(null)
  const [addresses, setAddresses] = useState<ExternalIdentityProvider | null>(null)
  const actions = useItemActions<ExternalIdentityProvider>({
    object: '제공자를',
    path: (provider) => `${providersPath}/${encodeURIComponent(provider.slug)}`,
    refresh: [providersKey, ['federation', 'providers']],
  })
  const add = <AddButton onClick={() => setEditing('new')}>제공자 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="외부 계정 로그인 (OIDC)"
          description="Google, Microsoft, Okta 같은 외부 계정으로 이 시스템에 로그인하게 해요."
          action={providers.length ? add : null}
        />
        <ListState
          query={query}
          failed="제공자 목록을 불러오지 못했어요."
          empty={providers.length === 0}
          emptyTitle="연결한 제공자가 없어요"
          emptyDescription="제공자를 추가하면 로그인 화면에 그 계정으로 로그인하는 버튼이 생겨요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>제공자</TableHead>
                <TableHead>종류</TableHead>
                <TableHead>이메일 도메인</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {providers.map((provider) => (
                <TableRow key={provider.id}>
                  <NameCell name={provider.name} enabled={provider.enabled} detail={provider.issuer} />
                  <TableCell>
                    <Badge variant="outline">{KIND_LABELS[provider.kind]}</Badge>
                  </TableCell>
                  <TextCell title={provider.emailDomains.join(', ')}>{provider.emailDomains.join(', ') || '제한 없음'}</TextCell>
                  <RowControls
                    name={provider.name}
                    enabled={provider.enabled}
                    pending={actions.pending}
                    offWarning={'로그인 화면에서 이 계정으로 로그인하는 버튼이 사라져요. 이 방법으로만 로그인하던 사람은 들어올 수 없게 돼요.'}
                    onToggle={(enabled) => actions.toggle(provider, enabled)}
                    onEdit={() => setEditing(provider)}
                    onDelete={() => actions.askDelete(provider)}
                    menu={[{ label: '연결 주소', icon: <Link2Icon />, onSelect: () => setAddresses(provider) }]}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <OidcProviderDialog
          existing={editing === 'new' ? undefined : editing}
          taken={providers.map((provider) => provider.slug)}
          onClose={() => setEditing(null)}
          onSaved={actions.reload}
        />
      ) : null}
      {addresses ? (
        <ConnectDialog
          title={`${addresses.name} 연결 주소`}
          description="제공자의 관리 화면에 앱을 등록할 때 넣는 주소예요."
          fields={providerAddresses(addresses.callbackUrl)}
          onClose={() => setAddresses(null)}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 제공자를 삭제할까요?`}
          description="설정과 저장된 비밀키, 이 제공자로 이어진 계정 연결이 지워져요. 사용자 계정은 그대로 남아요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}
