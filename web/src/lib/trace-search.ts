const CODE = /(?:^|[^0-9A-Z])WP[- ]?([0-9A-HJKMNP-TV-Z]{4})[- ]?([0-9A-HJKMNP-TV-Z]{4})[- ]?([0-9A-HJKMNP-TV-Z]{4})(?![0-9A-Z])/i

/** The trace code in what an administrator pasted: the bare code, or the whole line a person copied from an error. */
export function traceCodeIn(text: string): string | null {
  const match = CODE.exec(text)
  return match ? `WP-${match[1]}-${match[2]}-${match[3]}`.toUpperCase() : null
}

export type RequestFailure = { cause: string; reason: string; status: number | null; method: string | null; errorName: string | null; cfRay: string | null }

const CATEGORIES: Record<string, string> = {
  sqlite_schema: 'DB에 필요한 표나 열이 없어요. 마이그레이션이 끝났는지 확인하세요.',
  sqlite_constraint: 'DB 제약 조건에 맞지 않는 값이 들어왔어요.',
  sqlite_busy: 'DB가 다른 작업으로 잠겨 있었어요.',
  d1_error: 'DB(D1)가 오류로 답했어요.',
  page_invalid_request: '잘못되거나 변조된 로그인 주소로 들어왔어요.',
  page_request_expired: '만료된 로그인 요청으로 들어왔어요.',
  page_app_misconfigured: '앱의 로그인 설정이 맞지 않아요.',
  page_access_denied: '이 앱에 접근할 권한이 없어서 막았어요.',
  page_server_error: '앱 로그인을 처리하다가 서버에서 오류가 났어요.',
  invalid_client: '등록되지 않았거나 잘못된 앱(client_id)이에요.',
  client_disabled: '꺼져 있는 앱이에요.',
  unauthorized_client: '이 앱에 허용되지 않은 로그인 방식이에요.',
  invalid_redirect: '앱에 등록되지 않은 리디렉션 주소예요.',
  invalid_redirect_uri: '앱에 등록되지 않은 리디렉션 주소예요.',
  redirect_uri_mismatch: '앱에 등록되지 않은 리디렉션 주소예요.',
  invalid_scope: '앱이 허용되지 않은 권한 범위를 요청했어요.',
  access_denied: '접근이 거절됐어요.',
}

const PLACES: Record<string, string> = {
  opaque_auth_start: '비밀번호 확인 시작',
  opaque_auth_finish: '비밀번호 확인 마무리',
  mfa_password_start: '추가 인증 전 비밀번호 확인 시작',
  mfa_password_finish: '추가 인증 전 비밀번호 확인 마무리',
  mfa_state_unavailable: '2차 인증 상태 확인',
  mfa_delivery_failed: '인증 코드 보내기',
  mfa_enrollment_failed: '2차 인증 등록',
  mfa_provider_unavailable: '외부 2차 인증 서비스 연결',
  oauth_policy_unavailable: '앱 접근 정책 확인',
  oauth_device_issuance_failed: '기기 로그인 요청 만들기',
  oauth_ciba_issuance_failed: '로그인 승인 요청 만들기',
  oauth_rate_budget_failed: '앱 로그인 요청 횟수 확인',
  oauth_callback_session_failed: '포털 로그인 마무리: 세션 확인',
  oauth_callback_exchange_failed: '포털 로그인 마무리: 코드 교환',
  oauth_callback_invalid_response: '포털 로그인 마무리: 응답 확인',
  oauth_grant_revocation_failed: '앱 권한 회수',
  oauth_device_lookup_failed: '기기 로그인 코드 찾기',
  oauth_decision_failed: '앱 로그인 승인 처리',
  auth_handler_failed: '로그인 처리',
  device_risk_unavailable: '기기 위험 확인',
  audit_write_failed: '감사 로그 쓰기',
  audit_finalize_failed: '감사 로그 마무리',
}

/** What a `system.request.failed` event recorded, in words; null when the context cannot be read. */
export function requestFailureOf(raw: string | null): RequestFailure | null {
  try {
    const context = JSON.parse(raw ?? '') as Record<string, unknown>
    const text = (value: unknown) => (typeof value === 'string' && value ? value : null)
    const reason = text(context.reason)
    if (!reason) return null
    const parts = reason.split(': ')
    const place = parts.map((part) => PLACES[part]).find(Boolean)
    const category = parts.map((part) => CATEGORIES[part]).find(Boolean)
    return {
      cause: [place ? `${place} 단계에서 실패했어요.` : null, category].filter(Boolean).join(' ') || '서버가 요청을 처리하지 못했어요.',
      reason,
      status: typeof context.status === 'number' ? context.status : null,
      method: text(context.method),
      errorName: text(context.errorName),
      cfRay: text(context.cfRay),
    }
  } catch {
    return null
  }
}
