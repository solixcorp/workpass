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

const reasons = new Map([
  ['mfa-required', '2차 인증이 필요해요'], ['mfa_required', '2차 인증이 필요해요'], ['step_up_required', '추가 확인이 필요해요'],
  ['step-up-or-inactive', '계정이 비활성 상태이거나 추가 확인이 필요해요'], ['location-denied', '앱을 열 수 있는 장소가 아니에요'],
  ['location_denied', '앱을 열 수 있는 장소가 아니에요'], ['session-location-changed', '로그인한 장소가 바뀌었어요'],
  ['device_risk_denied', '기기를 안전한 것으로 확인하지 못했어요'], ['device_posture_denied', '기기가 앱의 보안 요건에 맞지 않아요'],
  ['external-organization-restricted', '외부 조직에 허용된 앱이 아니에요'], ['external_organization_restricted', '외부 조직에 허용된 앱이 아니에요'],
  ['app-policy-denied', '앱에 설정된 접근 조건에 맞지 않아요'], ['inline-hook-denied', '연결된 확인 규칙이 접근을 거절했어요'],
  ['application_not_registered', '사용할 수 있는 앱으로 등록되지 않았어요'], ['consent-denied', '사용자가 정보 전달에 동의하지 않았어요'],
  ['replayed-request', '이미 처리한 로그인 요청이에요'], ['no-nameid', '사용자를 식별할 정보가 없어요'],
  ['invalid-session-time', '로그인 세션이 유효하지 않아요'], ['oversized-context', '로그인 요청 정보가 허용된 크기를 넘었어요'],
  ['wrong-number', '화면에 표시된 번호와 선택한 번호가 달라요'],
])
export const outcomeOf = (event: { kind: string; reason: string | null }) => event.reason ? '거절됨' : event.kind === 'opening' ? '앱 열기'
  : event.kind === 'authorization' ? '로그인 승인' : event.kind === 'autofill' ? '자동 입력 정보 전달' : '로그인 성공'
export const refusalOf = (reason: string) => reasons.get(reason) ?? '접근 조건을 충족하지 못했어요'
