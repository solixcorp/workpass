/** The shared account of one SWA app, as `/api/admin/swa-applications/:id/vault` shows it. The password never comes back. */
export type SwaVault = {
  configured: boolean
  username: string
  hasPassword: boolean
  usernameSelector: string
  passwordSelector: string
  submitSelector: string
  allowUserOverride: boolean
  updatedAt: string | null
}

export type SwaVaultDraft = {
  username: string
  password: string
  usernameSelector: string
  passwordSelector: string
  submitSelector: string
  allowUserOverride: boolean
}

export class SwaVaultError extends Error {}

/** What the server looks for when nothing else is set (src/swa/vault.ts). An empty field in the form means these. */
export const SWA_DEFAULT_SELECTORS = {
  usernameSelector: 'input[type="email"], input[name="username"], input[type="text"]',
  passwordSelector: 'input[type="password"]',
  submitSelector: 'button[type="submit"], input[type="submit"]',
} as const

type SelectorKey = keyof typeof SWA_DEFAULT_SELECTORS
const SELECTOR_KEYS = Object.keys(SWA_DEFAULT_SELECTORS) as SelectorKey[]

const ownSelector = (vault: SwaVault, key: SelectorKey) => (vault[key] === SWA_DEFAULT_SELECTORS[key] ? '' : vault[key])

export const hasOwnSelectors = (vault: SwaVault) => SELECTOR_KEYS.some((key) => ownSelector(vault, key) !== '')

export function swaVaultDraft(vault: SwaVault): SwaVaultDraft {
  return {
    username: vault.username,
    password: '',
    usernameSelector: ownSelector(vault, 'usernameSelector'),
    passwordSelector: ownSelector(vault, 'passwordSelector'),
    submitSelector: ownSelector(vault, 'submitSelector'),
    allowUserOverride: vault.allowUserOverride,
  }
}

/** The save body: the password only when a new one was typed, a selector only when it changes. Throws what has to be fixed. */
export function swaVaultBody(draft: SwaVaultDraft, vault: SwaVault, isSelector: (value: string) => boolean = () => true) {
  const username = draft.username.trim()
  if (!username || username.length > 512) throw new SwaVaultError('사이트에 로그인할 사용자 이름을 입력해 주세요.')
  if (!vault.hasPassword && !draft.password) throw new SwaVaultError('사이트에 로그인할 비밀번호를 입력해 주세요.')
  if (draft.password.length > 4096) throw new SwaVaultError('비밀번호가 너무 길어요.')
  const selectors: Partial<Record<SelectorKey, string>> = {}
  for (const key of SELECTOR_KEYS) {
    const value = draft[key].trim() || SWA_DEFAULT_SELECTORS[key]
    if (value === vault[key]) continue
    if (value.length > 512 || !isSelector(value)) throw new SwaVaultError('로그인 화면의 칸을 찾는 CSS 선택자를 확인해 주세요.')
    selectors[key] = value
  }
  return {
    username,
    ...(draft.password ? { password: draft.password } : {}),
    ...selectors,
    allowUserOverride: draft.allowUserOverride,
  }
}

/**
 * The page people sign in on. The server binds its site (the origin, as browsers name it: no path, no slash at the end)
 * and the portal opens the page itself, so both come from the one address.
 */
export function swaSignInPage(text: string): { origin: string; address: string } {
  let url: URL | null = null
  try {
    url = new URL(text.trim())
  } catch {
    // Reported below.
  }
  if (!url || url.protocol !== 'https:') throw new SwaVaultError('https://로 시작하는 주소를 넣으세요.')
  if (url.username || url.password || url.hash) throw new SwaVaultError('주소에 #이나 계정 정보를 넣을 수 없어요.')
  if (url.href.length > 2048) throw new SwaVaultError('주소가 너무 길어요.')
  return { origin: url.origin, address: url.href }
}
