import { useQuery } from '@tanstack/react-query'
import { ExternalLinkIcon } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { discoveryQuery, integrationQuery } from '@/lib/integrations'
import { CopyField, MoreSettings, Section, SettingRow } from './parts'

const TITLE = '앱에 입력할 WorkPass 정보'

/** What the other side has to be told about this system, for one app. Nothing for a method that needs nothing. */
export function WorkpassAddresses({ slug, protocol, service = false }: { slug: string; protocol: string; service?: boolean }) {
  if (protocol === 'oidc') return <OidcAddresses service={service} />
  return protocol === 'saml' || protocol === 'wsfed' ? <EndpointAddresses slug={slug} protocol={protocol} /> : null
}

function OidcAddresses({ service }: { service: boolean }) {
  const discovery = useQuery(discoveryQuery)
  const d = discovery.data
  const issuer = d?.issuer ?? `${window.location.origin}/api/auth`
  const endpoints: Array<[string, string | undefined]> = service
    ? [['토큰 엔드포인트', d?.token_endpoint], ['공개 키 (JWKS)', d?.jwks_uri]]
    : [
        ['인증 엔드포인트', d?.authorization_endpoint],
        ['토큰 엔드포인트', d?.token_endpoint],
        ['사용자 정보 엔드포인트', d?.userinfo_endpoint],
        ['공개 키 (JWKS)', d?.jwks_uri],
        ['로그아웃 엔드포인트', d?.end_session_endpoint],
        ['로그인 요청 등록 엔드포인트 (PAR)', d?.pushed_authorization_request_endpoint],
        ['기기 인증 엔드포인트', d?.device_authorization_endpoint],
      ]
  return (
    <Section title={TITLE}>
      <SettingRow title="발급자 (Issuer)" description="대부분의 라이브러리는 이 값 하나로 나머지 주소를 자동으로 찾아요.">
        <CopyField label="발급자 (Issuer)" value={issuer} />
      </SettingRow>
      <SettingRow title="디스커버리 문서" description="설정 화면이 메타데이터나 디스커버리 주소를 물으면 이 주소를 넣으세요.">
        <CopyField label="디스커버리 문서" value={`${issuer}/.well-known/openid-configuration`} />
      </SettingRow>
      {/* Most libraries need nothing but the issuer. */}
      {discovery.isPending ? (
        <div className="py-5">
          <Skeleton className="h-10 rounded-md" />
        </div>
      ) : (
        <MoreSettings title="엔드포인트 하나씩 보기" fields={[]}>
          {endpoints
            .filter(([, value]) => value)
            .map(([label, value]) => (
              <SettingRow key={label} title={label}>
                <CopyField label={label} value={value!} />
              </SettingRow>
            ))}
        </MoreSettings>
      )}
    </Section>
  )
}

function EndpointAddresses({ slug, protocol }: { slug: string; protocol: 'saml' | 'wsfed' }) {
  const { data, error } = useQuery(integrationQuery(slug))
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>앱에 입력할 주소를 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  if (!data) return <Skeleton className="h-48 rounded-lg" />
  const endpoints = data.endpoints ?? {}
  const rows: Array<[string, string | undefined, string?]> =
    protocol === 'saml'
      ? [
          ['로그인 주소 (SSO)', endpoints.sso],
          ['로그아웃 주소 (SLO)', endpoints.slo],
          ['포털 시작 로그인 주소', endpoints.login, '포털에서 이 앱의 로그인을 시작하는 주소예요.'],
        ]
      : [['로그인 주소', endpoints.signin]]
  return (
    <Section title={TITLE}>
      <SettingRow title="메타데이터 주소" description="앱이 지원하면 이 주소 하나로 로그인 주소와 인증서를 모두 읽어요.">
        <CopyField label="메타데이터 주소" value={endpoints.metadata ?? ''} />
        <div>
          <Button asChild variant="outline" size="sm">
            <a href={endpoints.metadata} target="_blank" rel="noreferrer">
              <ExternalLinkIcon data-icon="inline-start" />
              메타데이터 열기
            </a>
          </Button>
        </div>
      </SettingRow>
      {rows
        .filter(([, value]) => value)
        .map(([label, value, description]) => (
          <SettingRow key={label} title={label} description={description}>
            <CopyField label={label} value={value!} />
          </SettingRow>
        ))}
    </Section>
  )
}
