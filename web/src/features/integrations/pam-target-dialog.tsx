import { useState } from 'react'
import { ChoiceField, AreaField, FormDialog, GroupsField, NameFields, SwitchField, TextField } from './connection-parts'
import { serverTargetBody, type ServerTargetDraft } from './connection-rules'
import type { PamTarget } from './pam-tab'
import { useFormSave } from './use-connections'

export type AdminPamTarget = PamTarget & { allowedGroupIds: string[]; hasBastionSecret: boolean; enabled: boolean }

const targetsPath = '/api/admin/pam/targets'
const PROTOCOLS = [
  { value: 'ssh', label: 'SSH (Linux)' },
  { value: 'rdp', label: 'RDP (Windows)' },
] as const
const PORTS = { ssh: '22', rdp: '3389' } as const
const KNOWN = {
  'Invalid target': '서버를 저장하지 못했어요. 입력한 값을 다시 확인해 주세요.',
  'Target already exists': '이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.',
  'Target changed; reload and retry': '그사이 다른 사람이 설정을 바꿨어요. 창을 닫고 다시 열어 주세요.',
}

export function PamTargetDialog({ existing, taken, onClose, onSaved }: { existing?: AdminPamTarget; taken: string[]; onClose: () => void; onSaved: () => unknown }) {
  const [draft, setDraft] = useState<ServerTargetDraft>({
    name: existing?.name ?? '',
    slug: existing?.slug ?? '',
    protocol: existing?.protocol ?? 'ssh',
    hostname: existing?.hostname ?? '',
    port: String(existing?.port ?? PORTS.ssh),
    principals: existing?.allowedPrincipals.join(', ') ?? '',
    groupIds: existing?.allowedGroupIds ?? [],
    ttl: String((existing?.maxTtlSeconds ?? 1800) / 60),
    secret: '',
    requireMfa: existing?.requireMfa ?? true,
  })
  const change = (fields: Partial<ServerTargetDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const save = useFormSave({
    path: existing ? `${targetsPath}/${encodeURIComponent(existing.slug)}` : targetsPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '서버를 저장했어요.' : '서버를 추가했어요.',
    fallback: '서버를 저장하지 못했어요. 다시 시도해 주세요.',
    known: KNOWN,
    onSaved,
  })
  const { failure } = save

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '서버 추가'}
      description={existing ? '저장하면 다음에 발급하는 접속 권한부터 적용돼요.' : '서버와 접속할 수 있는 사람을 정해요. 추가하면 바로 켜져요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(serverTargetBody(draft, existing, taken))}
      onClose={onClose}
    >
      <NameFields
        prefix="pam"
        name={draft.name}
        slug={draft.slug}
        editing={!!existing}
        maxLength={200}
        slugHint="인증서와 감사 로그에서 이 서버를 가리키는 이름이에요. 만든 뒤에는 바꿀 수 없어요."
        placeholder="운영 웹 서버"
        slugPlaceholder="prod-web"
        failure={failure}
        onChange={change}
      />
      <ChoiceField
        id="pam-protocol"
        label="접속 방식"
        description={existing ? '만든 뒤에는 바꿀 수 없어요.' : undefined}
        failure={failure}
        value={draft.protocol}
        options={PROTOCOLS}
        disabled={!!existing}
        onChange={(protocol) => change({ protocol, ...(draft.port === PORTS[draft.protocol] ? { port: PORTS[protocol] } : {}) })}
      />
      <div className="grid gap-5 sm:grid-cols-[minmax(0,1fr)_7rem] sm:gap-4">
        <TextField id="pam-host" label="서버 이름이나 IP 주소" failure={failure} maxLength={253} className="font-mono text-[13px]" placeholder="web1.internal.example.com" value={draft.hostname} onChange={(hostname) => change({ hostname })} />
        <TextField id="pam-port" label="포트" failure={failure} inputMode="numeric" value={draft.port} onChange={(port) => change({ port })} />
      </div>
      <AreaField
        id="pam-principals"
        label="서버 계정"
        description="서버에 있는 계정 이름이에요. 쉼표로 구분하고, 사용자는 이 중에서 골라 접속해요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder={draft.protocol === 'ssh' ? 'deploy, ubuntu' : 'CORP\\operator'}
        value={draft.principals}
        onChange={(principals) => change({ principals })}
      />
      <GroupsField id="pam-groups" label="접속할 수 있는 그룹" failure={failure} selected={draft.groupIds} onChange={(groupIds) => change({ groupIds })} />
      {draft.protocol === 'ssh' ? (
        <TextField
          id="pam-ttl"
          label="인증서 유효 시간 (분)"
          description="사용자가 고를 수 있는 가장 긴 시간이에요. 480분(8시간)까지 쓸 수 있어요."
          failure={failure}
          inputMode="numeric"
          value={draft.ttl}
          onChange={(ttl) => change({ ttl })}
        />
      ) : (
        <TextField
          id="pam-secret"
          label="게이트웨이 비밀키"
          description={existing?.hasBastionSecret ? '저장되어 있어요. 바꿀 때만 32자 이상으로 입력해 주세요.' : 'RDP 게이트웨이가 티켓을 확인할 때 쓰는 비밀키예요. 게이트웨이와 똑같이 32자 이상으로 넣어 주세요.'}
          failure={failure}
          type="password"
          autoComplete="new-password"
          maxLength={512}
          value={draft.secret}
          onChange={(secret) => change({ secret })}
        />
      )}
      <SwitchField id="pam-mfa" label="추가 인증 요구" description="접속 권한을 받기 전에 2차 인증을 마쳐야 해요." checked={draft.requireMfa} onChange={(requireMfa) => change({ requireMfa })} />
    </FormDialog>
  )
}
