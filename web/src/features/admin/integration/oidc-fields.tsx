import { useQuery } from '@tanstack/react-query'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { marked, type Problems } from '@/lib/field-problems'
import { discoveryQuery, type ApprovalMethod, type ClientType } from '@/lib/integrations'
import { grantOptions, type OidcDraft } from '@/lib/oidc-client'
import { useAdminAccess } from '@/lib/use-admin-access'
import { GrantsField, MoreSettings, SettingRow, UriListField } from './parts'

const USER_SCOPES: Array<{ key: string; label: string; description: string }> = [
  { key: 'profile', label: '프로필', description: '이름과 프로필 사진' },
  { key: 'email', label: '이메일', description: '이메일 주소와 확인 여부' },
  { key: 'phone', label: '전화번호', description: '등록된 전화번호' },
  { key: 'groups', label: '그룹', description: '소속 그룹 이름' },
]

const ADVANCED = ['grants', 'resources', 'postLogoutRedirectUris', 'backchannelLogoutUri'] as const

/** The settings of an OAuth client, for a new app and an existing one alike: what every app needs, then the rest folded. */
export function OidcFields({
  type,
  draft,
  onChange,
  problems,
  approval,
}: {
  type: ClientType
  draft: OidcDraft
  onChange: (draft: OidcDraft) => void
  problems?: Problems
  approval?: ApprovalMethod
}) {
  const { can } = useAdminAccess()
  const discovery = useQuery(discoveryQuery)
  const { options, locked } = grantOptions(type, discovery.data, draft.grants)
  const patch = (next: Partial<OidcDraft>) => onChange({ ...draft, ...next })
  const service = type === 'service'

  return (
    <>
      {service ? (
        <SettingRow title="범위 (Scope)" description="이 앱이 토큰에 담아 받을 수 있는 권한이에요. API가 정한 이름을 그대로 넣으세요." field="scopes" problems={problems}>
          <UriListField
            label="범위"
            addLabel="범위 추가"
            placeholder="reports.read"
            values={draft.scopes}
            onChange={(scopes) => patch({ scopes })}
            max={20}
            problem={problems?.scopes}
          />
        </SettingRow>
      ) : (
        <>
          {draft.grants.includes('authorization_code') ? (
            <SettingRow
              title="로그인 리다이렉트 주소"
              description="로그인이 끝나면 이 주소로 돌아가요. 앱이 보내는 redirect_uri와 글자 하나까지 같아야 해요."
              field="redirectUris"
              problems={problems}
            >
              <UriListField
                label="로그인 리다이렉트 주소"
                placeholder={type === 'native' ? 'myapp://callback' : 'https://app.example.com/callback'}
                values={draft.redirectUris}
                onChange={(redirectUris) => patch({ redirectUris })}
                problem={problems?.redirectUris}
              />
            </SettingRow>
          ) : null}
          <SettingRow title="받을 수 있는 정보" description="앱이 사용자에 대해 읽을 수 있는 항목이에요. 사용자를 구분하는 값(openid)은 항상 포함돼요.">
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

      {approval ? (
        <SettingRow title="로그인 유지" description="앱이 사용자에게 다시 승인을 요청하지 않고 토큰을 갱신할 수 있어요.">
          <Field orientation="horizontal">
            <Checkbox id="oidc-keep-sign-in" checked={draft.grants.includes('refresh_token')} onCheckedChange={(on) => patch({ grants: on === true ? [approval, 'refresh_token'] : [approval] })} />
            <FieldLabel htmlFor="oidc-keep-sign-in">로그인 유지 허용</FieldLabel>
          </Field>
        </SettingRow>
      ) : <MoreSettings title={service ? '고급 설정' : '고급 설정: 토큰, 로그아웃'} fields={ADVANCED} problems={problems}>
        {service ? null : (
          <SettingRow title="부여 방식" description="앱이 토큰을 받는 방법이에요." field="grants" problems={problems}>
            <GrantsField options={options} locked={locked} value={draft.grants} onChange={(grants) => patch({ grants })} />
          </SettingRow>
        )}
        {(service || type === 'web') && draft.tokenEndpointAuthMethod ? (
          <SettingRow title="클라이언트 인증 방식" description="앱이 토큰을 요청할 때 비밀키를 보내는 방법이에요.">
            <Select
              value={draft.tokenEndpointAuthMethod}
              onValueChange={(value) => {
                if (value === 'client_secret_basic' || value === 'client_secret_post') patch({ tokenEndpointAuthMethod: value })
              }}
            >
              <SelectTrigger aria-label="클라이언트 인증 방식" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="client_secret_basic">인증 헤더 (client_secret_basic)</SelectItem>
                  <SelectItem value="client_secret_post">요청 본문 (client_secret_post)</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </SettingRow>
        ) : null}
        <SettingRow title="토큰 보호" description="토큰이 유출돼도 다른 곳에서 쓰지 못하게 해요.">
          <FieldGroup className="gap-3">
            {draft.grants.includes('authorization_code') ? (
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
            ) : null}
            <Field orientation="horizontal">
              <Checkbox id="oidc-dpop" checked={draft.dpop} onCheckedChange={(on) => patch({ dpop: on === true })} />
              <FieldContent>
                <FieldLabel htmlFor="oidc-dpop">DPoP 필수</FieldLabel>
                <FieldDescription>토큰 요청마다 소유 증명(DPoP) 헤더를 요구해요.</FieldDescription>
              </FieldContent>
            </Field>
          </FieldGroup>
        </SettingRow>
        <SettingRow title="리소스 주소" description="앱이 토큰을 받아 쓸 API의 주소예요. 서버 설정(OAUTH_RESOURCES)에 등록된 주소만 넣을 수 있어요." field="resources" problems={problems}>
          <UriListField
            label="리소스 주소"
            placeholder="https://api.example.com"
            allowEmpty
            max={100}
            values={draft.resources}
            onChange={(resources) => patch({ resources })}
            problem={problems?.resources}
          />
        </SettingRow>
        {service ? null : (
          <>
            <SettingRow
              title="로그아웃 리다이렉트 주소"
              description="앱에서 로그아웃한 사용자를 돌려보낼 주소예요."
              field="postLogoutRedirectUris"
              problems={problems}
            >
              <UriListField
                label="로그아웃 리다이렉트 주소"
                placeholder={type === 'native' ? 'myapp://signed-out' : 'https://app.example.com'}
                allowEmpty
                values={draft.postLogoutRedirectUris}
                onChange={(postLogoutRedirectUris) => patch({ postLogoutRedirectUris })}
                problem={problems?.postLogoutRedirectUris}
              />
            </SettingRow>
            <SettingRow
              title="백채널 로그아웃 주소"
              description="WorkPass에서 이 앱의 접근을 끊을 때 앱에도 로그아웃하라고 알리는 주소예요. 승인된 주소만 저장할 수 있어요."
              field="backchannelLogoutUri"
              problems={problems}
            >
              <Input
                aria-label="백채널 로그아웃 주소"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://app.example.com/backchannel-logout"
                value={draft.backchannelLogoutUri}
                {...marked(problems, 'backchannelLogoutUri')}
                onChange={(event) => patch({ backchannelLogoutUri: event.target.value })}
              />
              <p className="text-[13px] text-ink-2">
                {can('POST', '/api/admin/oidc-logout-approvals') ? (
                  <a href="/admin/integrations?tab=approvals" target="_blank" rel="noreferrer" className="text-ink underline underline-offset-4">
                    로그아웃 주소 승인하기 (새 탭)
                  </a>
                ) : (
                  '주소 승인은 최고 관리자만 할 수 있어요.'
                )}
              </p>
              {draft.backchannelLogoutUri.trim() ? (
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
              ) : null}
            </SettingRow>
          </>
        )}
      </MoreSettings>}
    </>
  )
}
