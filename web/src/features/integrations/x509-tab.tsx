import { useMutation, useQuery } from '@tanstack/react-query'
import { FingerprintIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Table, TableBody, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { ActionsHead, AddButton, AddressBlock, AreaField, FormDialog, NameCell, RowControls, SwitchField, TextCell, TextField } from './connection-parts'
import { anchorBody, errorText, type AnchorDraft, type Failure } from './connection-rules'
import { ConnectDialog, ListState, SectionHeading, SetupFold } from './hub-parts'
import { useItemActions } from './use-connections'

type Anchor = {
  id: string
  name: string
  subjectDn: string
  fingerprintSha256: string
  certificatePem: string
  allowedEmailDomains: string[]
  revokedSerials: string[]
  enabled: boolean
}

const anchorsPath = '/api/admin/x509-trust-anchors'
const anchorsKey = ['admin', 'integrations', 'x509'] as const

/** The certificate authorities whose smart card certificates may sign in. */
export function X509Tab() {
  const query = useQuery({ queryKey: anchorsKey, queryFn: () => apiFetch<{ anchors: Anchor[] }>(anchorsPath) })
  const anchors = query.data?.anchors ?? []
  const [editing, setEditing] = useState<Anchor | 'new' | null>(null)
  const [certificate, setCertificate] = useState<Anchor | null>(null)
  const actions = useItemActions<Anchor>({
    object: '인증 기관을',
    path: (anchor) => `${anchorsPath}/${encodeURIComponent(anchor.id)}`,
    refresh: [anchorsKey],
  })
  const add = <AddButton onClick={() => setEditing('new')}>인증 기관 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="스마트카드 로그인 (X.509)"
          description="사원증이나 보안 카드에 든 인증서로 로그인하게 해요. 인증서에 적힌 이메일과 같은 사용자로 로그인하고, 관리자와 2차 인증이 필요한 사용자는 쓸 수 없어요."
          action={anchors.length ? add : null}
        />
        <ListState
          query={query}
          failed="인증 기관 목록을 불러오지 못했어요."
          empty={anchors.length === 0}
          emptyTitle="등록한 인증 기관이 없어요"
          emptyDescription="카드 인증서를 발급한 기관(CA)의 인증서를 등록하면 그 카드로 로그인할 수 있어요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>인증 기관</TableHead>
                <TableHead>이메일 도메인</TableHead>
                <TableHead>막은 인증서</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {anchors.map((anchor) => (
                <TableRow key={anchor.id}>
                  <NameCell name={anchor.name} enabled={anchor.enabled} detail={anchor.subjectDn} />
                  <TextCell title={anchor.allowedEmailDomains.join(', ')}>{anchor.allowedEmailDomains.join(', ') || '제한 없음'}</TextCell>
                  <TextCell>{anchor.revokedSerials.length ? `${anchor.revokedSerials.length}개` : '없음'}</TextCell>
                  <RowControls
                    name={anchor.name}
                    enabled={anchor.enabled}
                    pending={actions.pending}
                    offWarning={'이 기관이 발급한 카드로는 로그인할 수 없게 돼요.'}
                    onToggle={(enabled) => actions.toggle(anchor, enabled)}
                    onEdit={() => setEditing(anchor)}
                    onDelete={() => actions.askDelete(anchor)}
                    menu={[{ label: '인증서 정보', icon: <FingerprintIcon />, onSelect: () => setCertificate(anchor) }]}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
        <SetupFold title="카드 로그인 주소" open={anchors.length > 0}>
          <AddressBlock
            items={[
              {
                label: '로그인 주소',
                value: `${window.location.origin}/auth/x509/start`,
                hint: '카드를 꽂고 이 주소를 열면 로그인돼요. 앞단(Cloudflare 등)에서 클라이언트 인증서를 요청하도록 설정해 두어야 해요.',
              },
            ]}
          />
        </SetupFold>
      </section>

      {editing ? <AnchorDialog existing={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={actions.reload} /> : null}
      {certificate ? (
        <ConnectDialog
          title={`${certificate.name} 인증서`}
          description="발급 기관이 알려 준 값과 같은지 확인할 수 있어요."
          fields={[
            { label: '주체 (Subject)', value: certificate.subjectDn },
            { label: '지문 (SHA-256)', value: certificate.fingerprintSha256 },
          ]}
          onClose={() => setCertificate(null)}
        />
      ) : null}
      {actions.deleting ? (
        <ConfirmDialog
          open
          title={`${actions.deleting.name} 인증 기관을 삭제할까요?`}
          description="이 기관이 발급한 카드로 로그인할 수 없게 되고, 카드와 사용자의 연결도 지워져요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

const KNOWN = {
  'Invalid or duplicate certificate': '인증 기관을 추가하지 못했어요. 이미 등록한 인증서이거나 인증 기관(CA)의 인증서가 아니에요.',
  'Invalid certificate': '인증 기관을 저장하지 못했어요. 입력한 값을 다시 확인해 주세요.',
}

function AnchorDialog({ existing, onClose, onSaved }: { existing?: Anchor; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [draft, setDraft] = useState<AnchorDraft>({
    name: existing?.name ?? '',
    certificate: existing?.certificatePem ?? '',
    domains: existing?.allowedEmailDomains.join(', ') ?? '',
    revoked: existing?.revokedSerials.join('\n') ?? '',
    enabled: false,
  })
  const [failure, setFailure] = useState<Failure | null>(null)
  const change = (fields: Partial<AnchorDraft>) => setDraft((current) => ({ ...current, ...fields }))

  const save = useMutation({
    mutationFn: (body: object) =>
      apiFetch(existing ? `${anchorsPath}/${encodeURIComponent(existing.id)}` : anchorsPath, { method: existing ? 'PUT' : 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success(existing ? '인증 기관을 저장했어요.' : '인증 기관을 추가했어요.')
      await onSaved()
      onClose()
    },
    onError: (error) => setFailure({ message: errorText(error, '인증 기관을 저장하지 못했어요. 다시 시도해 주세요.', KNOWN) }),
  })

  function submit() {
    const result = anchorBody(draft, !!existing)
    setFailure(result.ok ? null : result.failure)
    if (result.ok) save.mutate(result.body)
  }

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '인증 기관 추가'}
      description="카드 인증서를 발급한 기관과, 그 카드로 로그인할 수 있는 사람의 범위를 정해요."
      pending={save.isPending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={submit}
      onClose={onClose}
    >
      <TextField id="x509-name" label="이름" failure={failure} maxLength={200} placeholder="사원증 인증 기관" value={draft.name} onChange={(name) => change({ name })} />
      <AreaField
        id="x509-certificate"
        label="인증 기관(CA) 인증서 (PEM)"
        description={existing ? '인증서는 바꿀 수 없어요. 새 인증서는 인증 기관을 하나 더 추가해서 등록해 주세요.' : '카드 인증서를 직접 서명한 기관의 인증서 하나를 붙여 넣어 주세요. 저장한 뒤에는 바꿀 수 없어요.'}
        failure={failure}
        rows={5}
        className="font-mono text-xs"
        readOnly={!!existing}
        placeholder="-----BEGIN CERTIFICATE-----"
        value={draft.certificate}
        onChange={(certificate) => change({ certificate })}
      />
      <AreaField
        id="x509-domains"
        label="이메일 도메인"
        description="인증서의 이메일이 이 도메인일 때만 로그인할 수 있어요. 비워 두면 제한하지 않아요."
        failure={failure}
        placeholder="example.com, partner.com"
        value={draft.domains}
        onChange={(domains) => change({ domains })}
      />
      <AreaField
        id="x509-revoked"
        label="막을 인증서의 일련번호"
        description="잃어버리거나 폐기한 카드예요. 한 줄에 하나씩 16진수로 입력해 주세요."
        failure={failure}
        rows={3}
        className="font-mono text-xs"
        placeholder="0A:1B:2C:3D"
        value={draft.revoked}
        onChange={(revoked) => change({ revoked })}
      />
      {existing ? null : (
        <SwitchField id="x509-enabled" label="바로 켜기" description="켜면 이 기관이 발급한 카드로 바로 로그인할 수 있어요." checked={draft.enabled} onChange={(enabled) => change({ enabled })} />
      )}
    </FormDialog>
  )
}
