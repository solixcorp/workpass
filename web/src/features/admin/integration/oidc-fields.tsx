import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import type { ClientType, GrantKey, OidcClient } from '@/lib/integrations'
import { GrantsField, SettingRow, UriListField } from './parts'

export type OidcDraft = {
  grants: GrantKey[]
  redirectUris: string[]
  postLogoutRedirectUris: string[]
  scopes: string[]
  tokenEndpointAuthMethod?: 'client_secret_basic' | 'client_secret_post'
  resources: string[]
  requirePkce: boolean
  dpop: boolean
  backchannelLogoutUri: string
  backchannelLogoutSessionRequired: boolean
}

const USER_SCOPES: Array<{ key: string; label: string; description: string }> = [
  { key: 'profile', label: '프로필', description: '이름과 사용자 이름' },
  { key: 'email', label: '이메일', description: '이메일 주소와 확인 여부' },
  { key: 'phone', label: '전화번호', description: '등록된 전화번호' },
  { key: 'groups', label: '그룹', description: '소속 그룹 이름' },
]

export function defaultOidcDraft(type: ClientType): OidcDraft {
  return {
    grants: type === 'service' ? ['client_credentials'] : ['authorization_code'],
    redirectUris: [''],
    postLogoutRedirectUris: [],
    scopes: type === 'service' ? [''] : ['profile', 'email'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    resources: [],
    requirePkce: true,
    dpop: false,
    backchannelLogoutUri: '',
    backchannelLogoutSessionRequired: false,
  }
}

export function draftFromClient(client: OidcClient & { tokenEndpointAuthMethod?: string; resources?: string[] }): OidcDraft {
  const user = client.applicationType !== 'service'
  const method = client.tokenEndpointAuthMethod
  return {
    grants: client.grants,
    redirectUris: client.redirectUris.length ? client.redirectUris : [''],
    postLogoutRedirectUris: client.postLogoutRedirectUris,
    // Preserve clients provisioned with a different method, such as private_key_jwt.
    tokenEndpointAuthMethod: method === 'client_secret_post' || method === 'client_secret_basic' ? method : undefined,
    resources: client.resources ?? [],
    scopes: user ? client.scopes.filter((scope) => scope !== 'openid' && scope !== 'offline_access') : client.scopes.length ? client.scopes : [''],
    requirePkce: client.requirePkce,
    dpop: client.dpop,
    backchannelLogoutUri: client.backchannelLogoutUri ?? '',
    backchannelLogoutSessionRequired: client.backchannelLogoutSessionRequired ?? false,
  }
}

/** The request body for the server, with blank rows dropped. */
export function oidcBody(type: ClientType, draft: OidcDraft) {
  const clean = (values: string[]) => values.map((value) => value.trim()).filter(Boolean)
  return {
    grants: draft.grants,
    redirectUris: type === 'service' ? [] : clean(draft.redirectUris),
    postLogoutRedirectUris: type === 'service' ? [] : clean(draft.postLogoutRedirectUris),
    scopes: clean(draft.scopes),
    tokenEndpointAuthMethod: type === 'service' || type === 'web' ? draft.tokenEndpointAuthMethod : undefined,
    resources: clean(draft.resources),
    requirePkce: draft.requirePkce,
    dpop: draft.dpop,
    backchannelLogoutUri: type === 'service' ? null : draft.backchannelLogoutUri.trim() || null,
    backchannelLogoutSessionRequired: type === 'service' ? false : draft.backchannelLogoutSessionRequired,
  }
}

export function oidcDraftProblem(type: ClientType, draft: OidcDraft): string | null {
  if (type !== 'service' && !draft.redirectUris.some((uri) => uri.trim())) return '로그인 리다이렉트 주소를 하나 이상 넣으세요.'
  if (type === 'service' && !draft.scopes.some((scope) => scope.trim())) return '이 앱이 받을 수 있는 범위를 하나 이상 넣으세요.'
  return null
}

/** The grant options each kind of app may use. */
function grantOptions(type: ClientType): { options: GrantKey[]; locked: GrantKey[] } {
  if (type === 'service') return { options: ['client_credentials'], locked: ['client_credentials'] }
  if (type === 'spa') return { options: ['authorization_code', 'refresh_token', 'device_code'], locked: ['authorization_code'] }
  return { options: ['authorization_code', 'refresh_token', 'device_code', 'ciba'], locked: ['authorization_code'] }
}

export function OidcFields({
  type,
  draft,
  onChange,
}: {
  type: ClientType
  draft: OidcDraft
  onChange: (draft: OidcDraft) => void
}) {
  const { options, locked } = grantOptions(type)
  const patch = (next: Partial<OidcDraft>) => onChange({ ...draft, ...next })
  const service = type === 'service'

  return (
    <>
      <SettingRow
        title="부여 방식"
        description={service ? '이 앱은 사용자 없이 자기 이름으로 토큰을 받아요.' : '앱이 토큰을 받는 방법이에요.'}
      >
        <GrantsField options={options} locked={locked} value={draft.grants} onChange={(grants) => patch({ grants })} />
        {draft.grants.includes('device_code') || draft.grants.includes('ciba') ? (
          <p className="text-[13px] text-ink-2">
            기기 코드와 CIBA는 서버에서 해당 기능이 켜져 있어야 동작해요.
          </p>
        ) : null}
      </SettingRow>

      {(service || type === 'web') && draft.tokenEndpointAuthMethod ? (
        <SettingRow title="클라이언트 인증 방식" description="앱이 토큰을 요청할 때 비밀키를 보내는 방법이에요.">
          <Select value={draft.tokenEndpointAuthMethod} onValueChange={(value) => {
            if (value === 'client_secret_basic' || value === 'client_secret_post') patch({ tokenEndpointAuthMethod: value })
          }}>
            <SelectTrigger aria-label="클라이언트 인증 방식"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="client_secret_basic">인증 헤더 (client_secret_basic)</SelectItem>
                <SelectItem value="client_secret_post">요청 본문 (client_secret_post)</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
        </SettingRow>
      ) : null}
      <SettingRow title="리소스 주소" description="앱이 토큰을 요청할 수 있는 API의 등록된 리소스 주소를 넣으세요. 선택 사항이에요.">
        <UriListField label="리소스 주소" placeholder="https://api.example.com" allowEmpty max={100}
          values={draft.resources} onChange={(resources) => patch({ resources })} />
      </SettingRow>
      <SettingRow title="토큰 보호" description="토큰이 유출돼도 다른 곳에서 쓰지 못하게 하는 설정이에요.">
        <FieldGroup className="gap-3">
          {service ? null : (
            <Field orientation="horizontal">
              <Checkbox
                id="oidc-pkce"
                checked={type === 'web' ? draft.requirePkce : true}
                disabled={type !== 'web'}
                onCheckedChange={(on) => patch({ requirePkce: on === true })}
              />
              <FieldContent>
                <FieldLabel htmlFor="oidc-pkce">PKCE 필수</FieldLabel>
                <FieldDescription>
                  {type === 'web' ? '코드를 가로채도 토큰을 받지 못하게 해요.' : '이 유형의 앱은 항상 PKCE를 써요.'}
                </FieldDescription>
              </FieldContent>
            </Field>
          )}
          <Field orientation="horizontal">
            <Checkbox id="oidc-dpop" checked={draft.dpop} onCheckedChange={(on) => patch({ dpop: on === true })} />
            <FieldContent>
              <FieldLabel htmlFor="oidc-dpop">DPoP 필수</FieldLabel>
              <FieldDescription>토큰 요청마다 소유 증명(DPoP) 헤더를 요구해요.</FieldDescription>
            </FieldContent>
          </Field>
        </FieldGroup>
      </SettingRow>

      {service ? (
        <SettingRow title="범위" description="이 앱이 요청할 수 있는 범위예요. API가 정한 이름을 그대로 넣으세요.">
          <UriListField
            label="범위"
            addLabel="범위 추가"
            placeholder="reports.read"
            values={draft.scopes}
            onChange={(scopes) => patch({ scopes })}
            max={20}
          />
        </SettingRow>
      ) : (
        <>
          <SettingRow
            title="로그인 리다이렉트 주소"
            description="로그인이 끝나면 인증 응답과 코드를 이 주소로 보내요."
          >
            <UriListField
              label="로그인 리다이렉트 주소"
              placeholder={type === 'native' ? 'myapp://callback' : 'https://app.example.com/callback'}
              values={draft.redirectUris}
              onChange={(redirectUris) => patch({ redirectUris })}
            />
          </SettingRow>
          <SettingRow
            title="로그아웃 리다이렉트 주소"
            description="앱이 세션을 닫은 뒤 사용자를 이 주소 중 하나로 돌려보내요. 선택 사항이에요."
          >
            <UriListField
              label="로그아웃 리다이렉트 주소"
              placeholder="https://app.example.com"
              allowEmpty
              values={draft.postLogoutRedirectUris}
              onChange={(postLogoutRedirectUris) => patch({ postLogoutRedirectUris })}
            />
          </SettingRow>
          <SettingRow
            title="백채널 로그아웃 주소"
            description="사용자가 앱에서 로그아웃되어야 할 때 이 주소로 로그아웃 토큰을 보내요. 선택 사항이에요. ‘연동’ 화면의 ‘로그아웃 주소 승인’에서 먼저 승인한 주소만 저장할 수 있어요."
          >
            <Input
              aria-label="백채널 로그아웃 주소"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://app.example.com/backchannel-logout"
              value={draft.backchannelLogoutUri}
              onChange={(event) => patch({ backchannelLogoutUri: event.target.value })}
            />
            <Field orientation="horizontal">
              <Checkbox
                id="oidc-bcl-session"
                checked={draft.backchannelLogoutSessionRequired}
                onCheckedChange={(on) => patch({ backchannelLogoutSessionRequired: on === true })}
              />
              <FieldContent>
                <FieldLabel htmlFor="oidc-bcl-session">세션 ID 포함</FieldLabel>
                <FieldDescription>로그아웃 토큰에 세션 ID(sid)를 넣어, 앱이 그 세션만 끝낼 수 있게 해요.</FieldDescription>
              </FieldContent>
            </Field>
          </SettingRow>
          <SettingRow title="받을 수 있는 정보" description="앱이 사용자에 대해 읽을 수 있는 항목이에요. 기본 신원 정보(openid)는 항상 포함돼요.">
            <FieldGroup className="gap-3">
              {USER_SCOPES.map((scope) => (
                <Field key={scope.key} orientation="horizontal">
                  <Checkbox
                    id={`oidc-scope-${scope.key}`}
                    checked={draft.scopes.includes(scope.key)}
                    onCheckedChange={(on) =>
                      patch({ scopes: on === true ? [...draft.scopes, scope.key] : draft.scopes.filter((s) => s !== scope.key) })
                    }
                  />
                  <FieldContent>
                    <FieldLabel htmlFor={`oidc-scope-${scope.key}`}>{scope.label}</FieldLabel>
                    <FieldDescription>{scope.description}</FieldDescription>
                  </FieldContent>
                </Field>
              ))}
            </FieldGroup>
          </SettingRow>
        </>
      )}
    </>
  )
}
