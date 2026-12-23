export type DeleteResult = {
  deleted: boolean
  providerRemoved?: boolean
  providerKind?: 'oidc' | 'saml' | 'wsfed' | 'swa' | null
  providerShared?: boolean
}

/** With the particle each one takes. */
const PROVIDER_LABEL: Record<string, string> = {
  oidc: '로그인 클라이언트를',
  saml: 'SAML 서비스 제공자를',
  wsfed: 'WS-Fed 신뢰 당사자를',
  swa: '비밀번호 대행 등록을',
}

/** What the server did besides removing the app card, in one sentence. */
export function deleteMessage(result: DeleteResult): string {
  if (result.providerRemoved && result.providerKind) return `앱과 ${PROVIDER_LABEL[result.providerKind] ?? '연동을'} 삭제했어요.`
  if (result.providerShared) return '앱을 삭제했어요. 같은 연동을 쓰는 다른 앱이 있어서 연동은 남겨 두었어요.'
  return '앱을 삭제했어요.'
}
