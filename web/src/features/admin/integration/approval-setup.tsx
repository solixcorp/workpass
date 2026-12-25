import { useQuery } from '@tanstack/react-query'
import { CopyButton } from '@/components/copy-button'
import { Skeleton } from '@/components/ui/skeleton'
import { approvalEndpoint, approvalMethodStatus, discoveryQuery, integrationQuery, type ApprovalMethod, type OidcClient } from '@/lib/integrations'
import { CopyField, MoreSettings, Section, SettingRow } from './parts'

const quote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

function curlExample(method: ApprovalMethod, client: OidcClient, start: string, token: string) {
  const device = method === 'device_code'
  const code = device ? 'device_code' : 'auth_req_id'
  const grant = device ? 'urn:ietf:params:oauth:grant-type:device_code' : 'urn:openid:params:grant-type:ciba'
  const authMethod = client.tokenEndpointAuthMethod
  const clientId = '  --data-urlencode "client_id=$client_id"'
  const auth = !client.confidential ? clientId : authMethod === 'client_secret_post'
    ? `${clientId} \\\n  --data-urlencode "client_secret=$CLIENT_SECRET"`
    : '  --user "$client_id:$CLIENT_SECRET"'

  return `(
set -e
client_id=${quote(client.clientId)}
${client.confidential ? ': "${CLIENT_SECRET:?Set CLIENT_SECRET on your server}"\n' : ''}${device ? '' : ': "${LOGIN_HINT:?Set LOGIN_HINT to the employee login}"\n'}start=$(curl -sS ${quote(start)} \\
${auth} \\
${device ? '' : '  --data-urlencode "login_hint=$LOGIN_HINT" \\\n'}  --data-urlencode ${quote(`scope=${client.scopes.join(' ')}`)})
code=$(jq -er '.${code}' <<< "$start")
interval=$(jq -er '.interval' <<< "$start")
${device ? `jq -r '"Open \\(.verification_uri) and enter \\(.user_code)"' <<< "$start"` : `jq -r '"Show this number on the app: \\(.verification_number)"' <<< "$start"`}

while sleep "$interval"; do
  result=$(curl -sS ${quote(token)} \\
${auth} \\
    --data-urlencode ${quote(`grant_type=${grant}`)} \\
    --data-urlencode "${code}=$code")
  case $(jq -r '.error // empty' <<< "$result") in
    authorization_pending) continue ;;
    slow_down) interval=$((interval + 5)) ;;
    *) jq 'del(.access_token, .refresh_token, .id_token)' <<< "$result"
       jq -e '.access_token' <<< "$result" >/dev/null
       break ;;
  esac
done
)`
}

export function CreatedApprovalSetup({ slug, method }: { slug: string; method: ApprovalMethod }) {
  const integration = useQuery(integrationQuery(slug))
  if (integration.isPending) return <Skeleton className="h-28 rounded-lg" />
  if (!integration.data?.oidc) return <p role="alert" className="text-sm text-danger-text">연동 정보를 불러오지 못했어요. 앱을 열어 연동 설정에서 다시 확인하세요.</p>
  return <ApprovalSetup method={method} client={integration.data.oidc} />
}

export function ApprovalSetup({ method, client }: { method: ApprovalMethod; client: OidcClient }) {
  const discovery = useQuery(discoveryQuery)
  const device = method === 'device_code'
  const start = approvalEndpoint(method, discovery.data)
  const token = discovery.data?.token_endpoint
  const issuer = discovery.data?.issuer
  const why = approvalMethodStatus(method, discovery.data, discovery.isError)
  const example = start && token && !client.dpop && (!client.confidential || ['client_secret_basic', 'client_secret_post'].includes(client.tokenEndpointAuthMethod ?? ''))
    ? curlExample(method, client, start, token)
    : null

  return (
    <Section title={device ? '기기 코드 로그인 연결 정보' : '휴대폰 승인 로그인 연결 정보'}>
      <SettingRow title="클라이언트 ID"><CopyField label="클라이언트 ID" value={client.clientId} /></SettingRow>
      <SettingRow title="요청 범위 (scope)"><CopyField label="요청 범위" value={client.scopes.join(' ')} /></SettingRow>
      {why ? <p role="status" className="py-4 text-sm text-ink-2">{why}</p> : null}
      {start ? (
        <SettingRow title="로그인 요청 주소" description={device ? '기기에서 코드와 입력 주소를 받아요.' : '서버에서 확인 숫자를 받아 앱 화면에 보여 주세요.'}>
          <CopyField label="로그인 요청 주소" value={start} />
        </SettingRow>
      ) : null}
      {token ? <SettingRow title="토큰 주소"><CopyField label="토큰 주소" value={token} /></SettingRow> : null}
      {start && issuer ? (
        <SettingRow title={device ? '사람이 코드를 입력할 주소' : '휴대폰에서 승인할 주소'}>
          <CopyField label="승인 주소" value={new URL(device ? '/device' : '/ciba', issuer).href} />
        </SettingRow>
      ) : null}
      {start ? (
        <div className="flex flex-col gap-2 py-4 text-[13px] text-ink-2">
          <p>{device ? '코드는 발급한 뒤 10분 동안 쓸 수 있어요.' : '승인 요청은 5분 동안 유효해요. 직원은 등록한 승인 기기에서 앱 화면과 같은 숫자를 눌러요.'}</p>
          <p>처음에는 5초마다 토큰을 요청하세요. <code>slow_down</code> 응답을 받을 때마다 간격을 5초 더 늘리세요.</p>
        </div>
      ) : null}
      {example ? (
        <MoreSettings title="터미널 예제 보기 (curl)" fields={[]}>
          <div className="flex min-w-0 flex-col gap-3 py-4">
            <p className="text-[13px] text-ink-2">Bash와 jq가 필요해요. {client.confidential ? '서버에서 CLIENT_SECRET을 설정하세요. ' : ''}{device ? '' : 'LOGIN_HINT에 직원의 이메일이나 사용자 이름을 넣으세요. '}토큰은 예제 출력에 표시하지 않아요.</p>
            <CopyButton text={example} label="터미널 예제 복사" className="self-start" />
            <pre aria-label="터미널 예제" className="min-w-0 rounded-md border bg-tint p-3 font-mono text-xs leading-5 wrap-anywhere whitespace-pre-wrap">{example}</pre>
          </div>
        </MoreSettings>
      ) : null}
    </Section>
  )
}
