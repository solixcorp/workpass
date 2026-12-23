import type { Address } from './connection-parts'
import type { ExternalIdpKind } from './types'

export const KIND_LABELS: Record<ExternalIdpKind, string> = { google: 'Google', microsoft: 'Microsoft', okta: 'Okta', oidc: '다른 OIDC 제공자' }

/** What an OIDC provider asks for; the callback address already carries the provider's identifier. */
export function providerAddresses(callbackUrl: string): Address[] {
  return [
    { label: '리디렉션 URI (콜백 주소)', value: callbackUrl, hint: '로그인을 마친 사용자가 돌아오는 주소예요.' },
    { label: '로그인 시작 주소', value: callbackUrl.replace(/\/callback$/, '/start'), hint: '이 주소를 열면 로그인 화면을 거치지 않고 바로 제공자로 가요.' },
  ]
}

export function samlProviderAddresses(provider: { spEntityId: string; spAcsUrl: string; spMetadataUrl: string }): Address[] {
  return [
    { label: 'ACS 주소', value: provider.spAcsUrl, hint: '제공자가 로그인 결과를 보내는 주소예요. HTTP-POST로 받아요.' },
    { label: 'Entity ID (Audience)', value: provider.spEntityId, hint: '제공자가 이 시스템을 알아보는 이름이에요.' },
    { label: '메타데이터 주소', value: provider.spMetadataUrl, hint: '위의 두 값이 들어 있는 XML이에요. 주소로 가져오는 제공자라면 이것만 넣으면 돼요.' },
  ]
}
