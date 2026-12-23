import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { FieldDescription, FieldGroup, FieldLegend, FieldSet } from '@/components/ui/field'
import { AreaField, ChoiceField, FormDialog, NameFields, TextField } from './connection-parts'
import { authServerBody, type AuthServerDraft, type ClaimRule, type ClaimSource } from './connection-rules'
import { useFormSave } from './use-connections'

export type AuthServer = {
  id: string
  slug: string
  name: string
  description: string
  audiences: string[]
  scopes: string[]
  claimRules: ClaimRule[]
  accessTokenTtlSeconds: number
  enabled: boolean
  issuer: string
  discoveryUrl: string
  tokenUrl: string
  jwksUrl: string
}

const serversPath = '/api/admin/authorization-servers'
const SOURCES: ReadonlyArray<{ value: ClaimSource; label: string }> = [
  { value: 'email', label: '이메일' },
  { value: 'name', label: '이름' },
  { value: 'groups', label: '소속 그룹 이름' },
  { value: 'attribute', label: '사용자 속성' },
]
const KNOWN = {
  'Invalid authorization server settings': '인가 서버를 저장하지 못했어요. 토큰 대상과 범위, 클레임을 다시 확인해 주세요.',
  'Issuer slug already exists': '이미 쓰고 있는 식별자예요. 다른 값을 입력해 주세요.',
}

export function AuthServerDialog({
  existing,
  taken,
  onClose,
  onSaved,
}: {
  existing?: AuthServer
  taken: string[]
  onClose: () => void
  onSaved: (server: AuthServer) => unknown
}) {
  const [draft, setDraft] = useState<AuthServerDraft>({
    slug: existing?.slug ?? '',
    name: existing?.name ?? '',
    description: existing?.description ?? '',
    audiences: existing?.audiences.join('\n') ?? '',
    scopes: existing?.scopes.join(' ') ?? '',
    ttl: String(existing?.accessTokenTtlSeconds ?? 3600),
    rules: existing?.claimRules ?? [],
  })
  const change = (fields: Partial<AuthServerDraft>) => setDraft((current) => ({ ...current, ...fields }))
  const changeRule = (index: number, fields: Partial<ClaimRule>) =>
    change({ rules: draft.rules.map((rule, at) => (at === index ? { ...rule, ...fields } : rule)) })
  const save = useFormSave<{ server: AuthServer }>({
    path: existing ? `${serversPath}/${encodeURIComponent(existing.slug)}` : serversPath,
    method: existing ? 'PUT' : 'POST',
    done: existing ? '인가 서버를 저장했어요.' : '인가 서버를 추가했어요.',
    fallback: '인가 서버를 저장하지 못했어요. 다시 시도해 주세요.',
    known: KNOWN,
    onSaved: ({ server }) => onSaved(server),
  })
  const { failure } = save

  return (
    <FormDialog
      title={existing ? `${existing.name} 편집` : '인가 서버 추가'}
      description={existing ? '저장하면 다음에 발급하는 토큰부터 적용돼요.' : '토큰을 받을 API와 토큰에 담을 내용을 정해요. 추가하면 바로 켜지고, 접근 정책을 만들 때까지는 토큰을 발급하지 않아요.'}
      pending={save.pending}
      failure={failure}
      submitLabel={existing ? '저장' : '추가'}
      onSubmit={() => save.submit(authServerBody(draft, !!existing, taken))}
      onClose={onClose}
    >
      <NameFields
        prefix="cas"
        name={draft.name}
        slug={draft.slug}
        editing={!!existing}
        slugHint="발급자 주소에 들어가요. 만든 뒤에는 바꿀 수 없어요."
        slugPlaceholder="payments-api"
        failure={failure}
        onChange={change}
      />
      <AreaField id="cas-description" label="설명" failure={failure} maxLength={2000} value={draft.description} onChange={(description) => change({ description })} />
      <AreaField
        id="cas-audiences"
        label="토큰 대상 (Audience)"
        description="토큰을 받을 API의 주소나 이름을 한 줄에 하나씩 넣어 주세요. 앱이 대상을 정하지 않으면 첫 줄을 써요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder="https://api.example.com"
        value={draft.audiences}
        onChange={(audiences) => change({ audiences })}
      />
      <AreaField
        id="cas-scopes"
        label="범위 (Scope)"
        description="앱이 요청할 수 있는 권한이에요. 띄어쓰기로 구분해요. openid를 넣으면 로그인한 사용자의 ID 토큰도 받을 수 있어요."
        failure={failure}
        className="font-mono text-[13px]"
        placeholder="openid payments:read"
        value={draft.scopes}
        onChange={(scopes) => change({ scopes })}
      />
      <TextField
        id="cas-ttl"
        label="토큰 유효 시간 (초)"
        description="3600은 1시간이에요. 86400(24시간)까지 쓸 수 있어요."
        failure={failure}
        inputMode="numeric"
        value={draft.ttl}
        onChange={(ttl) => change({ ttl })}
      />
      <FieldSet>
        <FieldLegend variant="label">토큰에 담을 사용자 정보 (클레임)</FieldLegend>
        <FieldDescription>범위를 적으면 앱이 그 범위를 요청했을 때만 담아요.</FieldDescription>
        {draft.rules.map((rule, index) => (
          <FieldGroup key={index} className="gap-4 border-t pt-4">
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-medium text-ink">클레임 {index + 1}</span>
              <Button
                type="button"
                variant="destructive-ghost"
                size="icon-sm"
                aria-label={`클레임 ${index + 1} 삭제`}
                onClick={() => change({ rules: draft.rules.filter((_, at) => at !== index) })}
              >
                <Trash2Icon />
              </Button>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField id={`cas-claim-${index}`} label="클레임 이름" failure={failure} maxLength={128} placeholder="department" value={rule.name} onChange={(name) => changeRule(index, { name })} />
              <ChoiceField id={`cas-source-${index}`} label="담을 값" failure={failure} value={rule.source} options={SOURCES} onChange={(source) => changeRule(index, { source })} />
              {rule.source === 'attribute' ? (
                <TextField id={`cas-attribute-${index}`} label="사용자 속성 이름" failure={failure} maxLength={64} placeholder="department" value={rule.attribute ?? ''} onChange={(attribute) => changeRule(index, { attribute })} />
              ) : null}
              <TextField id={`cas-scope-${index}`} label="필요한 범위 (선택)" failure={failure} maxLength={100} value={rule.scope ?? ''} onChange={(scope) => changeRule(index, { scope })} />
            </div>
          </FieldGroup>
        ))}
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="self-start"
          disabled={draft.rules.length >= 32}
          onClick={() => change({ rules: [...draft.rules, { name: '', source: 'email' }] })}
        >
          <PlusIcon data-icon="inline-start" />
          클레임 추가
        </Button>
      </FieldSet>
    </FormDialog>
  )
}
