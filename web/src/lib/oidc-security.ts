import type { OidcClient } from '@/lib/integrations'

export type MtlsMethod = 'none' | 'tls_client_auth' | 'self_signed_tls_client_auth'
export type PublicJwk = { kty: 'RSA'; n: string; e: string; kid?: string; use?: string; alg?: string }

/** One OIDC client's advanced security, as `/api/admin/oauth-client-security/:clientId` keeps it. */
export type OidcSecurityProfile = {
  client_id: string
  require_par: boolean
  mtls_auth_method: MtlsMethod
  mtls_subject_dn: string | null
  mtls_cert_thumbprint_s256: string | null
  certificate_bound_access_tokens: boolean
  id_token_encrypted_response_alg: 'RSA-OAEP-256' | null
  id_token_encrypted_response_enc: 'A256GCM' | null
  id_token_encryption_jwk: PublicJwk | null
  updated_at: string | null
}

export type OidcSecurityDraft = {
  requirePar: boolean
  mtlsMethod: MtlsMethod
  subjectDn: string
  thumbprint: string
  certificateBound: boolean
  encryptIdToken: boolean
  encryptionJwk: string
}

export class OidcSecurityError extends Error {}

export function oidcSecurityDraft(profile: OidcSecurityProfile): OidcSecurityDraft {
  return {
    requirePar: profile.require_par,
    mtlsMethod: profile.mtls_auth_method,
    subjectDn: profile.mtls_subject_dn ?? '',
    thumbprint: profile.mtls_cert_thumbprint_s256 ?? '',
    certificateBound: profile.certificate_bound_access_tokens,
    encryptIdToken: profile.id_token_encryption_jwk !== null,
    encryptionJwk: profile.id_token_encryption_jwk ? JSON.stringify(profile.id_token_encryption_jwk, null, 2) : '',
  }
}

/**
 * Which options make sense for this client. The server stores any of them for any client, but:
 * PAR only concerns the authorization code flow, and its endpoint answers no cross-origin browser (SPA);
 * a public client has no place to keep a certificate's or a decryption key; a service gets no ID token.
 * An option that is already on stays visible, so it can be turned off.
 */
export function oidcSecurityOptions(client: Pick<OidcClient, 'applicationType' | 'grants'>, profile: OidcSecurityProfile) {
  const server = client.applicationType === 'web' || client.applicationType === 'service'
  return {
    par: profile.require_par || (client.applicationType !== 'spa' && client.grants.includes('authorization_code')),
    mtls: profile.mtls_auth_method !== 'none' || server,
    certificateBound: profile.certificate_bound_access_tokens || server,
    encryption: profile.id_token_encryption_jwk !== null || client.applicationType === 'web',
  }
}

const BASE64URL = /^[A-Za-z0-9_-]+$/
/** 32 bytes in base64url: the last character carries only four bits. */
const THUMBPRINT = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/
const PRIVATE_PARTS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

/** A thumbprint as the server keeps it; the hexadecimal form other tools print (`AB:CD:…`) is converted. */
export function normalizeThumbprint(text: string): string {
  const value = text.trim()
  const hex = value.replaceAll(':', '')
  if (!/^[0-9a-f]{64}$/i.test(hex)) return value
  return base64Url(Uint8Array.from(hex.match(/../g)!, (byte) => Number.parseInt(byte, 16)))
}

/** The SHA-256 thumbprint of the one certificate in a PEM text. Nothing leaves the browser. */
export async function certificateThumbprint(pem: string): Promise<string> {
  if (/PRIVATE KEY-----/.test(pem)) {
    throw new OidcSecurityError('개인 키가 들어 있어요. 개인 키는 앱에만 두고, 인증서(CERTIFICATE) 부분만 붙여 넣으세요.')
  }
  const certificates = [...pem.matchAll(/-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/g)]
  if (certificates.length > 1) throw new OidcSecurityError('인증서가 여러 개예요. 앱이 쓰는 인증서 하나만 붙여 넣으세요.')
  let der: Uint8Array<ArrayBuffer> | null = null
  try {
    der = Uint8Array.from(atob((certificates[0]?.[1] ?? '').replace(/\s/g, '')), (char) => char.charCodeAt(0))
  } catch {
    // Not base64: reported below.
  }
  // Every certificate is one DER SEQUENCE.
  if (!der || der.length < 64 || der[0] !== 0x30) {
    throw new OidcSecurityError('인증서를 읽지 못했어요. BEGIN CERTIFICATE부터 END CERTIFICATE까지 모두 붙여 넣으세요.')
  }
  return base64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', der)))
}

/** The public RSA key to encrypt ID tokens with, reduced to its public members. */
export function parseEncryptionJwk(text: string): PublicJwk {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    throw new OidcSecurityError('암호화 공개 키는 JSON 형식(JWK)이어야 해요.')
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new OidcSecurityError('암호화 공개 키는 JSON 형식(JWK)이어야 해요.')
  const jwk = value as Record<string, unknown>
  if (Array.isArray(jwk.keys)) throw new OidcSecurityError('키 목록(JWKS)이에요. keys 안에서 암호화에 쓸 키 하나만 붙여 넣으세요.')
  if (PRIVATE_PARTS.some((name) => Object.hasOwn(jwk, name))) {
    throw new OidcSecurityError('개인 키가 들어 있어 저장하지 않았어요. 개인 키를 가진 쪽은 토큰을 풀 수 있으니 앱에만 있어야 해요. 공개 키만 붙여 넣으세요.')
  }
  const { kty, n, e, kid, use, alg } = jwk
  if (kty !== 'RSA' || typeof n !== 'string' || typeof e !== 'string' || !BASE64URL.test(n) || !BASE64URL.test(e)) {
    throw new OidcSecurityError('RSA 공개 키(kty가 RSA이고 n과 e가 있는 JWK)만 쓸 수 있어요.')
  }
  if (use !== undefined && use !== 'enc') throw new OidcSecurityError('서명용 키예요. 용도(use)가 enc인 암호화용 키를 넣으세요.')
  if (alg !== undefined && alg !== 'RSA-OAEP-256') throw new OidcSecurityError('알고리즘(alg)이 RSA-OAEP-256인 키만 쓸 수 있어요.')
  if (kid !== undefined && (typeof kid !== 'string' || !kid || kid.length > 256)) throw new OidcSecurityError('키 ID(kid)는 1자에서 256자 사이의 글자여야 해요.')
  if (modulusBits(n) < 2048) throw new OidcSecurityError('2048비트 이상의 RSA 키를 넣으세요.')
  return { kty, n, e, ...(kid ? { kid } : {}), ...(use ? { use } : {}), ...(alg ? { alg } : {}) }
}

function modulusBits(n: string): number {
  let bytes: string
  try {
    bytes = atob(n.replaceAll('-', '+').replaceAll('_', '/'))
  } catch {
    return 0
  }
  let start = 0
  while (start < bytes.length && bytes.charCodeAt(start) === 0) start += 1
  return start === bytes.length ? 0 : (bytes.length - start) * 8 - Math.clz32(bytes.charCodeAt(start)) + 24
}

/** The whole profile, as the server replaces it on every save. Throws what the administrator has to fix. */
export function oidcSecurityBody(draft: OidcSecurityDraft) {
  const subjectDn = draft.subjectDn.trim()
  const thumbprint = normalizeThumbprint(draft.thumbprint)
  if (draft.mtlsMethod === 'tls_client_auth' && (!subjectDn || subjectDn.length > 4096)) {
    throw new OidcSecurityError('인증서의 주체 이름(Subject DN)을 입력해 주세요.')
  }
  if (draft.mtlsMethod === 'self_signed_tls_client_auth' && !THUMBPRINT.test(thumbprint)) {
    throw new OidcSecurityError('인증서 지문을 확인해 주세요. SHA-256 지문을 base64url로 적은 43자예요. 인증서를 붙여 넣으면 자동으로 채워져요.')
  }
  if (draft.encryptIdToken && !draft.encryptionJwk.trim()) throw new OidcSecurityError('ID 토큰을 암호화하려면 앱의 공개 키(JWK)를 넣어 주세요.')
  const jwk = draft.encryptIdToken ? parseEncryptionJwk(draft.encryptionJwk) : null
  return {
    require_par: draft.requirePar,
    mtls_auth_method: draft.mtlsMethod,
    mtls_subject_dn: draft.mtlsMethod === 'tls_client_auth' ? subjectDn : null,
    mtls_cert_thumbprint_s256: draft.mtlsMethod === 'self_signed_tls_client_auth' ? thumbprint : null,
    certificate_bound_access_tokens: draft.certificateBound,
    id_token_encrypted_response_alg: jwk ? 'RSA-OAEP-256' : null,
    id_token_encrypted_response_enc: jwk ? 'A256GCM' : null,
    id_token_encryption_jwk: jwk,
  }
}
