export const NAME_ID_FORMATS = ['emailAddress', 'persistent', 'transient', 'unspecified'] as const
export type NameIdFormat = (typeof NAME_ID_FORMATS)[number]

export const NAME_ID_LABELS: Record<NameIdFormat, string> = {
  emailAddress: '이메일 주소 (emailAddress)',
  persistent: '바뀌지 않는 고유 값 (persistent)',
  transient: '로그인할 때마다 바뀌는 값 (transient)',
  unspecified: '지정하지 않음 (unspecified)',
}

/** What the server knows about a SAML app; metadata is read into the same shape. */
export type SamlSettings = {
  entityId: string
  acsUrl: string
  /** All of them, the default one first. */
  acsUrls: string[]
  sloUrl: string | null
  nameIdFormat: NameIdFormat
  wantAuthnRequestsSigned: boolean
  /** Empty when there is none. */
  signingCertificate: string
}

export type SamlDraft = Omit<SamlSettings, 'acsUrl' | 'sloUrl'> & { sloUrl: string }

/** The server refuses metadata above this many bytes. */
export const METADATA_LIMIT = 262_144

export function emptySamlDraft(): SamlDraft {
  return { entityId: '', acsUrls: [''], sloUrl: '', nameIdFormat: 'emailAddress', wantAuthnRequestsSigned: true, signingCertificate: '' }
}

export function samlDraftFrom({ entityId, acsUrls, sloUrl, nameIdFormat, wantAuthnRequestsSigned, signingCertificate }: SamlSettings): SamlDraft {
  return { entityId, acsUrls, sloUrl: sloUrl ?? '', nameIdFormat, wantAuthnRequestsSigned, signingCertificate }
}

const addresses = (draft: SamlDraft) => [...new Set(draft.acsUrls.map((url) => url.trim()).filter(Boolean))]
const secure = (url: string) => /^https:\/\/[^/\s]\S*$/i.test(url) && URL.canParse(url)
const PEM = /^-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----$/

export function samlDraftProblem(draft: SamlDraft): string | null {
  const acsUrls = addresses(draft)
  const sloUrl = draft.sloUrl.trim()
  const certificate = draft.signingCertificate.trim()
  if (!draft.entityId.trim()) return '서비스 제공자의 엔티티 ID를 넣으세요.'
  if (acsUrls.length === 0) return 'ACS(어서션 소비자) 주소를 넣으세요.'
  if (!acsUrls.every(secure)) return 'ACS 주소는 https://로 시작하는 올바른 주소여야 해요.'
  if (sloUrl && !secure(sloUrl)) return '로그아웃 주소는 https://로 시작하는 올바른 주소여야 해요.'
  if (!certificate && draft.wantAuthnRequestsSigned) return '서명 인증서(PEM)를 넣으세요. 요청에 서명하지 않는 앱이면 ‘서명된 요청만 받기’를 끄세요.'
  if (certificate && !PEM.test(certificate)) return '서명 인증서는 -----BEGIN CERTIFICATE-----로 시작하는 PEM 형식이어야 해요.'
  return null
}

/** The body of both the create and the change request. */
export function samlBody(draft: SamlDraft): SamlSettings {
  const acsUrls = addresses(draft)
  return {
    entityId: draft.entityId.trim(),
    acsUrl: acsUrls[0] ?? '',
    acsUrls,
    sloUrl: draft.sloUrl.trim() || null,
    nameIdFormat: draft.nameIdFormat,
    wantAuthnRequestsSigned: draft.wantAuthnRequestsSigned,
    signingCertificate: draft.signingCertificate.trim(),
  }
}

/**
 * The form as the metadata describes the app, and a sentence on what changed. No draft when the metadata
 * belongs to another app: its addresses would receive this app's sign-ins.
 */
export function draftWithMetadata(draft: SamlDraft, metadata: SamlSettings, registered?: string): { draft: SamlDraft | null; text: string } {
  if (registered !== undefined && metadata.entityId !== registered) {
    return { draft: null, text: `다른 앱의 메타데이터예요. 이 앱의 엔티티 ID는 ${registered}인데, 메타데이터에는 ${metadata.entityId}로 적혀 있어요.` }
  }
  const found = [
    ...(registered === undefined ? ['엔티티 ID'] : []),
    metadata.acsUrls.length > 1 ? `ACS 주소 ${metadata.acsUrls.length}개` : 'ACS 주소',
    ...(metadata.sloUrl ? ['로그아웃 주소'] : []),
    'NameID 형식',
    ...(metadata.signingCertificate ? ['서명 인증서'] : []),
  ]
  return {
    // Metadata without a certificate does not make the one already entered wrong.
    draft: { ...samlDraftFrom(metadata), signingCertificate: metadata.signingCertificate || draft.signingCertificate },
    text: [
      `채운 항목: ${found.join(', ')}.`,
      ...(metadata.wantAuthnRequestsSigned ? [] : ['이 앱은 로그인 요청에 서명하지 않는다고 되어 있어 ‘서명된 요청만 받기’를 껐어요.']),
      '값을 확인하고 저장하세요.',
    ].join(' '),
  }
}
