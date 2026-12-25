/** What the public error page can say. The server picks one (src/pages/sign-in.ts); anything else is an invalid request. */
export const ERROR_KINDS = {
  invalid_request: {
    title: '잘못된 요청입니다',
    text: '로그인 주소가 올바르지 않아요. 이용하려던 앱에서 다시 로그인해 주세요.',
  },
  request_expired: {
    title: '로그인 요청이 만료됐어요',
    text: '시간이 오래 지났거나 접속 환경이 바뀌었어요. 이용하려던 앱에서 다시 로그인해 주세요.',
  },
  // An unknown app and an unregistered address read the same, so the page does not tell which apps exist.
  app_misconfigured: {
    title: '이 앱에 연결할 수 없어요',
    text: '앱의 로그인 설정이 WorkPass와 맞지 않아요. 앱 담당자나 관리자에게 아래 코드를 알려 주세요.',
  },
  access_denied: {
    title: '접근할 수 없어요',
    text: '이 앱을 쓸 권한이 없거나 허용되지 않은 접근이에요. 필요하면 관리자에게 문의하세요.',
  },
  server_error: {
    title: '일시적인 문제가 생겼어요',
    text: '잠시 후 다시 시도해 주세요. 계속되면 관리자에게 아래 추적 코드를 알려 주세요.',
  },
  // A sign-in from a client that does not say which browser it is (src/security/unidentified-client.ts).
  client_unidentified: {
    title: '이 브라우저로는 로그인할 수 없어요',
    text: '이 브라우저를 알아볼 수 없어서 로그인할 수 없어요. Chrome, Edge, Safari 같은 최신 브라우저로 다시 시도하세요.',
  },
} as const

export type ErrorKind = keyof typeof ERROR_KINDS

export function errorKind(code: unknown): ErrorKind {
  return typeof code === 'string' && Object.hasOwn(ERROR_KINDS, code) ? (code as ErrorKind) : 'invalid_request'
}
