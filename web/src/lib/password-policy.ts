/**
 * The password rules that need more than counting characters: the strength
 * score and the breached-password check. Under OPAQUE the server never sees a
 * password, so the policy toggles the admin sets (checkStrength, checkHibp)
 * can only run here, before registration starts.
 *
 * estimateStrength mirrors src/policies/password.ts on purpose, line for line,
 * so a policy's minScore means the same thing in both places;
 * tests/policies/browser-password-policy.test.ts holds them together.
 */

export type PolicyRules = { checkHibp?: boolean; checkStrength?: boolean; minScore?: number }

export const PASSWORD_REFUSAL = {
  breached: '유출된 적이 있는 비밀번호예요. 다른 비밀번호를 정하세요.',
  weak: '추측하기 쉬운 비밀번호예요. 반복되거나 이어지는 글자를 피하고 더 길게 정하세요.',
  unchecked: '비밀번호가 유출된 적이 있는지 확인하지 못했어요. 잠시 뒤에 다시 시도하세요.',
} as const

const COMMON_PASSWORDS = new Set([
  'password', '123456', '12345678', 'qwerty', 'abc123', '111111', '123456789',
  'password1', '123123', 'iloveyou', 'admin', 'welcome', 'monkey', 'dragon',
  'sunshine', 'princess', 'football', 'baseball', 'superman', 'letmein',
  'qwerty123', 'password123', '1q2w3e4r', 'qazwsx', '1234qwer', 'asdfgh',
  '654321', '555555', 'lovely', 'charlie', 'joshua', 'hunter', 'summer',
  'master', 'freedom', 'whatever', 'trustno1', 'starwars', 'hello123',
  'google', 'internet', 'service', 'canada', 'hello', 'ranger', 'shadow',
  'michael', 'matrix', 'cheese', 'ninja', 'azerty', 'solo', 'test123',
])

const KEYBOARD_ROWS = [
  'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890',
  'qazwsx', '1qaz2wsx', 'zaq1', 'qwaszx', 'poiuy', '1234qwer',
]

function leetNormalize(text: string): string {
  return text
    .replace(/[@4]/gi, 'a').replace(/8/gi, 'b').replace(/[({]/g, 'c')
    .replace(/3/gi, 'e').replace(/6/gi, 'g').replace(/1|!/gi, 'l')
    .replace(/0/gi, 'o').replace(/[$5]/gi, 's').replace(/7/gi, 't')
}

function countRepeatedRuns(password: string): number {
  let runs = 0
  for (let i = 0; i + 3 <= password.length; i += 1) {
    if (password[i] === password[i + 1] && password[i + 1] === password[i + 2]) {
      runs += 1
      i += 2
    }
  }
  return runs
}

function countRuns(lowered: string, sources: string[]): number {
  let runs = 0
  for (const source of sources) {
    for (let i = 0; i + 4 <= source.length; i += 1) {
      const chunk = source.slice(i, i + 4)
      if (lowered.includes(chunk) || lowered.includes([...chunk].reverse().join(''))) {
        runs += 1
        i += 3
      }
    }
  }
  return runs
}

/** A 0-4 score: length and character classes, minus repeats, sequences, keyboard runs and common passwords. */
export function estimateStrength(password: string): number {
  const lowered = leetNormalize(password.toLowerCase())
  let classes = ['a-z', 'A-Z', '0-9'].filter((range) => new RegExp(`[${range}]`).test(password)).length
  if (/[^A-Za-z0-9]/.test(password)) classes += 1
  if (COMMON_PASSWORDS.has(lowered) || COMMON_PASSWORDS.has(password.toLowerCase())) return 0
  const charset = classes === 0 ? 26 : classes === 1 ? 10 : classes === 2 ? 62 : classes === 3 ? 80 : 95
  const entropy = password.length * (Math.log2(charset) || 1)
  let score = entropy >= 95 ? 4 : entropy >= 70 ? 3 : entropy >= 50 ? 2 : entropy >= 35 ? 1 : 0
  const penalties =
    countRepeatedRuns(password) +
    countRuns(lowered, ['abcdefghijklmnopqrstuvwxyz', '0123456789']) +
    countRuns(lowered, KEYBOARD_ROWS)
  for (let left = penalties; left > 0; left -= 2) score -= 1
  return Math.max(0, Math.min(4, score))
}

/** The strength rule alone; synchronous so it can run with the other character checks. */
export function strengthProblem(password: string, rules: PolicyRules): string | null {
  if (!rules.checkStrength) return null
  return estimateStrength(password) < (rules.minScore ?? 2) ? PASSWORD_REFUSAL.weak : null
}

async function sha1Hex(password: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase()
}

/**
 * Whether the password appears in the breach corpus. Only the first five hex
 * digits of its SHA-1 leave the browser; the match against the returned range
 * happens here. Throws when the range cannot be fetched.
 */
export async function isBreachedPassword(password: string, headers: Record<string, string> = {}): Promise<boolean> {
  const hex = await sha1Hex(password)
  const response = await fetch(`/api/password/breach-range/${hex.slice(0, 5)}`, {
    credentials: 'same-origin',
    headers: { Accept: 'text/plain', ...headers },
  })
  if (!response.ok) throw new Error(`breach range lookup failed (${response.status})`)
  const suffix = hex.slice(5)
  for (const line of (await response.text()).split('\n')) {
    const [candidate, count] = line.trim().split(':')
    // Padding entries carry a count of 0 and are not real breaches.
    if (candidate?.toUpperCase() === suffix && Number(count ?? 0) > 0) return true
  }
  return false
}

/**
 * The strength and breach rules together, in Korean; null when the password
 * passes. A breach check that cannot run refuses the password, as the server
 * policy does: an admin who turned it on asked for it to be enforced.
 */
export async function policyProblem(password: string, rules: PolicyRules, headers: Record<string, string> = {}): Promise<string | null> {
  const weak = strengthProblem(password, rules)
  if (weak) return weak
  if (!rules.checkHibp) return null
  try {
    return (await isBreachedPassword(password, headers)) ? PASSWORD_REFUSAL.breached : null
  } catch {
    return PASSWORD_REFUSAL.unchecked
  }
}
