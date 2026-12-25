import { ApiError, apiFetch } from '@/lib/api'
import type { PortalApplication } from '@/lib/queries'
import { swaVaultBody, SwaVaultError, type SwaVault, type SwaVaultDraft } from '@/lib/swa-vault'

type Call = <T>(path: string, init?: RequestInit) => Promise<T>

/** The site a person's SWA app belongs to; null when the app has no address to go by. */
export function swaSite(app: Pick<PortalApplication, 'protocol' | 'launchUrl' | 'swaOrigin'>): string | null {
  if (app.protocol !== 'swa' || !app.launchUrl) return null
  if (app.swaOrigin) return app.swaOrigin
  try {
    return new URL(app.launchUrl).origin
  } catch {
    return null
  }
}

/** A one-time permission to be signed in at the site, good for some minutes. */
export async function swaGrant(site: string, call: Call = apiFetch): Promise<string> {
  return (await call<{ nonce: string }>('/api/swa/grants', { method: 'POST', body: JSON.stringify({ origin: site }) })).nonce
}

/**
 * The id the vault routes want. The app list does not carry it, and the only thing that names it to a person who is
 * not an administrator is a redeemed grant. That leaves two entries in the audit log, so it is asked for only when
 * the person opens their sign-in data, and kept for the visit.
 */
export async function swaAppId(site: string, call: Call = apiFetch): Promise<string> {
  const nonce = await swaGrant(site, call)
  const { attestation } = await call<{ attestation: { application: { id: string } } }>('/api/swa/exchange', { method: 'POST', body: JSON.stringify({ nonce }) })
  return attestation.application.id
}

/** Where to send the browser so that the extension fills in the sign-in page: it reads the grant from the fragment and removes it. */
export function swaOpenAddress(launchUrl: string, nonce: string): string {
  const url = new URL(launchUrl)
  url.hash = `wp_swa_grant=${encodeURIComponent(nonce)}`
  return url.href
}

/** The person's own entry has no say in whether others may have one. */
export function ownVaultBody(draft: SwaVaultDraft, vault: SwaVault, isSelector?: (value: string) => boolean) {
  const { allowUserOverride: _, ...body } = swaVaultBody(draft, vault, isSelector)
  return body
}

/** The administrator lets nobody keep an account of their own for this app. */
export const ownVaultForbidden = (error: unknown) => error instanceof ApiError && error.status === 403

export function ownVaultFailure(error: unknown): string {
  if (error instanceof SwaVaultError) return error.message
  if (ownVaultForbidden(error)) return '관리자가 이 앱에서는 내 계정을 쓰지 않도록 바꿨어요.'
  if (error instanceof ApiError && error.status === 409) return '서버가 비밀번호를 암호화할 준비가 되지 않아서 저장할 수 없어요. 관리자에게 알려 주세요.'
  if (error instanceof ApiError && error.status === 404) return '이 앱을 지금은 쓸 수 없어요. 관리자에게 문의하세요.'
  return '저장하지 못했어요. 잠시 뒤 다시 시도하세요.'
}
