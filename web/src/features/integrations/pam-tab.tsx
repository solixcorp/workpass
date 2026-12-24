import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { ActionsHead, AddButton, AddressBlock, LoadFailure, NameCell, RowControls, TextCell } from './connection-parts'
import { durationText, errorText } from './connection-rules'
import { ConnectDialog, ListState, SectionHeading, SetupFold } from './hub-parts'
import { PamTargetDialog, type AdminPamTarget } from './pam-target-dialog'
import { useItemActions } from './use-connections'

/** A server as the people who may use it see it. */
export type PamTarget = {
  id: string
  slug: string
  name: string
  protocol: 'ssh' | 'rdp'
  hostname: string
  port: number
  allowedPrincipals: string[]
  requireMfa: boolean
  maxTtlSeconds: number
}

type Grant = {
  id: string
  serial: number
  email: string
  targetName: string
  protocol: 'ssh' | 'rdp'
  principals: string[]
  expiresAt: string
  revokedAt: string | null
  consumedAt: string | null
}

const pamPath = '/api/admin/pam'
const pamKey = ['admin', 'integrations', 'pam'] as const
const targetsQuery = { queryKey: [...pamKey, 'targets'], queryFn: () => apiFetch<{ targets: AdminPamTarget[] }>(`${pamPath}/targets`) }
const grantsQuery = { queryKey: [...pamKey, 'grants'], queryFn: () => apiFetch<{ grants: Grant[] }>(`${pamPath}/grants`) }
const targetPath = (target: AdminPamTarget) => `${pamPath}/targets/${encodeURIComponent(target.slug)}`

/** Short-lived access to servers: which servers, what they must trust, and what has been handed out. */
export function PamTab() {
  const targets = useQuery(targetsQuery)
  const grants = useQuery(grantsQuery)
  const servers = Boolean(targets.data?.targets.length)
  return (
    <div className="flex flex-col gap-10">
      <TargetsSection />
      <TrustSection open={servers} />
      {/* With no server nobody can hold access, so an empty list would only repeat that. */}
      {targets.data && grants.data && !servers && grants.data.grants.length === 0 ? null : <GrantsSection />}
    </div>
  )
}

function TargetsSection() {
  const query = useQuery(targetsQuery)
  const targets = query.data?.targets ?? []
  const [editing, setEditing] = useState<AdminPamTarget | 'new' | null>(null)
  // Deleting a server takes its issued access along, and the person's own page lists servers too.
  const actions = useItemActions<AdminPamTarget>({ object: '서버를', path: targetPath, refresh: [pamKey, ['pam', 'targets']] })
  const add = <AddButton onClick={() => setEditing('new')}>서버 추가</AddButton>

  return (
    <>
      <section className="flex flex-col gap-4">
        <SectionHeading
          page
          title="서버 접속 권한 (SSH · RDP)"
          description="고른 그룹의 사용자가 내 보안 페이지에서 잠깐만 쓸 수 있는 접속 권한을 받아 서버에 들어가요. 서버 비밀번호를 나눠 줄 필요가 없어요."
          action={targets.length ? add : null}
        />
        <ListState
          query={query}
          failed="서버 목록을 불러오지 못했어요."
          empty={targets.length === 0}
          emptyTitle="등록한 서버가 없어요"
          emptyDescription="서버를 추가하고 접속할 수 있는 그룹을 정해 주세요."
          emptyAction={add}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>서버</TableHead>
                <TableHead>방식</TableHead>
                <TableHead>서버 계정</TableHead>
                <TableHead>유효 시간</TableHead>
                <ActionsHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {targets.map((target) => (
                <TableRow key={target.id}>
                  <NameCell name={target.name} enabled={target.enabled} detail={`${target.hostname}:${target.port}`} />
                  <TableCell>
                    <Badge variant="outline">{target.protocol.toUpperCase()}</Badge>
                  </TableCell>
                  <TextCell mono title={target.allowedPrincipals.join(', ')}>{target.allowedPrincipals.join(', ')}</TextCell>
                  <TextCell>{target.protocol === 'ssh' ? `최대 ${durationText(target.maxTtlSeconds)}` : '2분, 한 번'}</TextCell>
                  <RowControls
                    name={target.name}
                    enabled={target.enabled}
                    pending={actions.pending}
                    onToggle={(enabled) => actions.toggle(target, enabled)}
                    onEdit={() => setEditing(target)}
                    onDelete={() => actions.askDelete(target)}
                  />
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ListState>
      </section>

      {editing ? (
        <PamTargetDialog
          existing={editing === 'new' ? undefined : editing}
          taken={targets.map((target) => target.slug)}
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
          title={`${actions.deleting.name} 서버를 삭제할까요?`}
          description="설정과 접속 권한 발급 기록이 지워져요. 이미 발급한 SSH 인증서는 유효 시간이 끝날 때까지 쓸 수 있으니, 막아야 한다면 먼저 회수해 주세요."
          confirmLabel="삭제"
          pending={actions.removing}
          onCancel={() => actions.askDelete(null)}
          onConfirm={actions.remove}
        />
      ) : null}
    </>
  )
}

function TrustSection({ open }: { open: boolean }) {
  const ca = useQuery({ queryKey: [...pamKey, 'ca'], queryFn: () => apiFetch<{ opensshPublicKey: string; rotatedAt: string }>(`${pamPath}/ca`) })
  const [asking, setAsking] = useState(false)
  const rotate = useMutation({
    mutationFn: () => apiFetch(`${pamPath}/ca/rotate`, { method: 'POST' }),
    onSuccess: () => toast.success('인증 키를 교체했어요. 모든 SSH 서버에 새 공개 키를 넣어 주세요.'),
    onError: (error) => toast.error(errorText(error, '인증 키를 교체하지 못했어요. 다시 시도해 주세요.')),
    onSettled: () => {
      setAsking(false)
      return ca.refetch()
    },
  })

  return (
    <SetupFold title="서버에 미리 넣어 둘 값" open={open}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <p className="text-[13px] text-pretty text-ink-2">서버가 이 시스템이 발급한 접속 권한을 믿게 하려면 한 번 설정해야 해요.</p>
        {ca.data ? (
          <Button variant="outline" size="sm" onClick={() => setAsking(true)}>
            SSH 인증 키 교체
          </Button>
        ) : null}
      </div>
      {ca.isPending ? <Skeleton className="h-32 rounded-lg" /> : null}
      {ca.isError ? <LoadFailure query={ca}>SSH 인증 키를 불러오지 못했어요.</LoadFailure> : null}
      {ca.data ? (
        <AddressBlock
          items={[
            {
              label: 'SSH 인증 기관 공개 키',
              value: ca.data.opensshPublicKey,
              hint: `SSH 서버의 /etc/ssh/ca.pub에 저장하고 sshd_config에 아래 줄을 넣어 주세요. 마지막 교체: ${formatDateTime(ca.data.rotatedAt)}`,
            },
            { label: 'sshd_config에 넣을 줄', value: 'TrustedUserCAKeys /etc/ssh/ca.pub', hint: '이 키를 믿는 서버끼리는 계정 이름이 같으면 인증서를 함께 쓸 수 있어요. 서버마다 다른 계정 이름을 쓰면 나눌 수 있어요.' },
            { label: 'RDP 접속 확인 주소', value: `${window.location.origin}/api/pam/rdp/verify`, hint: 'RDP 게이트웨이가 접속 티켓을 확인할 때 불러요. 요청은 서버에 저장한 게이트웨이 비밀키로 서명해요.' },
          ]}
        />
      ) : null}
      {asking ? (
        <ConfirmDialog
          open
          title="SSH 인증 키를 교체할까요?"
          description="모든 SSH 서버의 ca.pub을 새 공개 키로 바꿀 때까지 새로 받은 인증서로는 접속할 수 없어요. 이전 공개 키를 지우기 전에는 이미 발급한 인증서도 계속 쓸 수 있어요. 키가 새어 나갔을 때나 정기 교체 때만 해 주세요."
          confirmLabel="교체"
          pending={rotate.isPending}
          onCancel={() => setAsking(false)}
          onConfirm={() => rotate.mutate()}
        />
      ) : null}
    </SetupFold>
  )
}

function GrantsSection() {
  const query = useQuery(grantsQuery)
  const grants = query.data?.grants ?? []
  const [asking, setAsking] = useState<Grant | null>(null)
  const [blocking, setBlocking] = useState<Grant | null>(null)
  const revoke = useMutation({
    mutationFn: (grant: Grant) => apiFetch(`${pamPath}/grants/${encodeURIComponent(grant.id)}/revoke`, { method: 'POST' }),
    onSuccess: (_, grant) => {
      toast.success('접속 권한을 회수했어요.')
      if (grant.protocol === 'ssh') setBlocking(grant)
    },
    onError: (error) => toast.error(errorText(error, '접속 권한을 회수하지 못했어요. 다시 시도해 주세요.')),
    onSettled: () => {
      setAsking(null)
      return query.refetch()
    },
  })

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading title="발급한 접속 권한" description="아직 유효 시간이 남은 것만 보여요. 필요 없어진 권한은 여기서 회수해요." />
      <ListState
        query={query}
        failed="발급한 접속 권한을 불러오지 못했어요."
        empty={grants.length === 0}
        emptyTitle="지금 유효한 접속 권한이 없어요"
        emptyDescription="사용자가 접속 권한을 받으면 유효 시간이 끝날 때까지 여기에 보여요."
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>사용자</TableHead>
              <TableHead>서버</TableHead>
              <TableHead>서버 계정</TableHead>
              <TableHead>끝나는 때</TableHead>
              <TableHead className="w-px">회수</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {grants.map((grant) => (
              <TableRow key={grant.id}>
                <TextCell title={grant.email}>{grant.email}</TextCell>
                <TextCell title={grant.targetName}>{grant.targetName} · {grant.protocol.toUpperCase()}</TextCell>
                <TextCell mono title={grant.principals.join(', ')}>{grant.principals.join(', ')}</TextCell>
                <TextCell>{formatDateTime(grant.expiresAt)}</TextCell>
                <TableCell className="w-px">
                  {grant.revokedAt ? (
                    <span className="flex items-center gap-2">
                      <Badge variant="outline">회수함</Badge>
                      {grant.protocol === 'ssh' ? (
                        <Button variant="ghost" size="sm" aria-label={`${grant.email} 차단 값 보기`} onClick={() => setBlocking(grant)}>
                          차단 값
                        </Button>
                      ) : null}
                    </span>
                  ) : grant.consumedAt ? (
                    <Badge variant="outline">이미 접속함</Badge>
                  ) : (
                    <Button variant="outline" size="sm" aria-label={`${grant.email}의 ${grant.targetName} 접속 권한 회수`} onClick={() => setAsking(grant)}>
                      회수
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      {asking ? (
        <ConfirmDialog
          open
          title="접속 권한을 회수할까요?"
          description={
            asking.protocol === 'ssh'
              ? '회수한 뒤 보여 드리는 값을 SSH 서버의 차단 목록에 넣어야 실제로 막혀요. 이미 열린 접속은 끊기지 않아요.'
              : '아직 쓰지 않은 티켓으로 더는 접속할 수 없어요.'
          }
          details={[
            { label: '사용자', value: asking.email },
            { label: '서버', value: asking.targetName },
            { label: '서버 계정', value: asking.principals.join(', ') },
          ]}
          confirmLabel="회수"
          pending={revoke.isPending}
          onCancel={() => setAsking(null)}
          onConfirm={() => revoke.mutate(asking)}
        />
      ) : null}
      {blocking ? (
        <ConnectDialog
          title="SSH 서버에서 이 인증서를 막아 주세요"
          description={`${blocking.email}의 인증서는 ${formatDateTime(blocking.expiresAt)}까지 유효해요. 그 전에 막으려면 ${blocking.targetName}의 차단 목록에 넣어 주세요.`}
          fields={[
            { label: '차단 목록 파일(revoked.txt)에 넣을 줄', value: `serial: ${blocking.serial}` },
            { label: '차단 목록을 만드는 명령', value: 'ssh-keygen -k -f /etc/ssh/revoked_keys -s /etc/ssh/ca.pub revoked.txt', hint: '이미 있는 목록에 더하려면 -k 뒤에 -u를 붙여 주세요.' },
            { label: 'sshd_config에 넣을 줄', value: 'RevokedKeys /etc/ssh/revoked_keys' },
          ]}
          onClose={() => setBlocking(null)}
        />
      ) : null}
    </section>
  )
}
