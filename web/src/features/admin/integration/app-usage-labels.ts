const channels = new Map([
  ['id_token', '로그인할 때 · 로그인 확인 정보'], ['userinfo', '앱이 사용자 정보를 조회할 때'],
  ['access_token', '앱에 접근 권한을 발급할 때'], ['introspection', '앱이 접근 권한을 확인할 때'],
  ['saml', '로그인할 때 · SAML'], ['wsfed', '로그인할 때 · WS-Federation'],
  ['swa', '로그인 양식을 자동으로 채울 때'], ['scim', '앱 계정을 동기화할 때'],
  ['gateway', '게이트웨이에서 앱으로 연결할 때'], ['oauth1', '앱 접근을 승인할 때'],
])
export const channelLabel = (channel: string) => channels.get(channel) ?? '앱으로 전달'

const methods = new Map([
  ['oidc', 'OpenID Connect'], ['saml', 'SAML'], ['wsfed', 'WS-Federation'], ['swa', '자동 입력'],
  ['authorization_code', 'OpenID Connect'], ['bookmark', '포털 링크'], ['gateway', '게이트웨이'], ['oauth1', 'OAuth 1.0'],
  ['urn:ietf:params:oauth:grant-type:device_code', '기기 코드'], ['urn:openid:params:grant-type:ciba', '휴대폰 승인'],
  ['urn:ietf:params:oauth:grant-type:token-exchange', '토큰 교환'], ['urn:ietf:params:oauth:grant-type:jwt-bearer', '서버 로그인'],
])
export const methodLabel = (method: string) => methods.get(method) ?? '앱 로그인'
