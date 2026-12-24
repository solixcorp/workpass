import { useQuery } from '@tanstack/react-query'
import { Link2Icon } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Table, TableBody, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { ActionsHead, AddButton, NameCell, RowControls, TextCell } from './connection-parts'
import { ConnectDialog, ListState, SectionHeading } from './hub-parts'
import { SamlProviderDialog, type SamlIdp } from './saml-idp-dialog'
import { samlProviderAddresses } from './sign-in-providers'
import { useItemActions } from './use-connections'

const providersPath = '/api/admin/saml-identity-providers'
const providersKey = ['admin', 'integrations', 'saml-identity-providers'] as const

/** Company accounts elsewhere that sign in here over SAML 2.0. */
export function SamlIdpTab() {
  const query = useQuery({ queryKey: providersKey, queryFn: () => apiFetch<{ providers: SamlIdp[] }>(providersPath) })
  const providers = query.data?.providers ?? []
  const [editing, setEditing] = useState<SamlIdp | 'new' | null>(null)
  const [addresses, setAddresses] = useState<SamlIdp | null>(null)
  const actions = useItemActions<SamlIdp>({
    object: '제공자를',
    path: (provider) => `${providersPath}/${encodeURIComponent(provider.slug)}`,
    refresh: [providersKey, ['federation', 'providers']],
    known: {
      'Invalid signing certificate': '서명 인증서의 기간이 지났거나 쓸 수 없는 형식이에요. 새 인증서로 바꾼 뒤 켜 주세요.',
      'Provider changed': '그사이 설정이 바뀌었어요. 다시 시도해 주세요.',
    },
  })
  const add = <AddButton onClick={() => setEditing('new')}>제공자 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="SAML 계정 로그인"
          description="SAML 2.0만 지원하는 협력사나 사내 로그인 시스템의 계정으로 이 시스템에 로그인하게 해요."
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
                <TableHead>이메일 도메인</TableHead>
                <TableHead>계정이 없을 때</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {providers.map((provider) => (
                <TableRow key={provider.id}>
                  <NameCell name={provider.name} enabled={provider.enabled} detail={provider.idpEntityId} />
                  <TextCell title={provider.emailDomains.join(', ')}>{provider.emailDomains.join(', ') || '제한 없음'}</TextCell>
                  <TextCell>{provider.jitProvisioning ? '새로 만들어요' : '로그인을 막아요'}</TextCell>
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
        <SamlProviderDialog
          existing={editing === 'new' ? undefined : editing}
          taken={providers.map((provider) => provider.slug)}
          onClose={() => setEditing(null)}
          onSaved={actions.reload}
        />
      ) : null}
      {addresses ? (
        <ConnectDialog
          title={`${addresses.name} 연결 주소`}
          description="제공자의 관리 화면에 이 시스템을 등록할 때 넣는 값이에요. 사용자의 이메일은 NameID(이메일 형식)나 email 속성으로 보내게 해 주세요."
          fields={samlProviderAddresses(addresses)}
          onClose={() => setAddresses(null)}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 제공자를 삭제할까요?`}
          description="설정과 이 제공자로 이어진 계정 연결이 지워져요. 사용자 계정은 그대로 남아요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}
