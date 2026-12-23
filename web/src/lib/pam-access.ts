import { ApiError } from '@/lib/api'

/** Short-lived access to a server (SSH certificate or RDP ticket): what is sent, and what a refusal means. */

type Target = { slug: string; protocol: 'ssh' | 'rdp'; hostname: string; port: number }
export type KeyMode = 'generate' | 'own'

/** The typed minutes, or null when the server would not take them. */
export function ttlMinutes(typed: string, longest: number): number | null {
  const minutes = Number(typed)
  return typed.trim() && Number.isInteger(minutes) && minutes >= 1 && minutes <= longest ? minutes : null
}

export function issueRequest(target: Target, principal: string, publicKey: string, minutes: number): { path: string; body: Record<string, unknown> } {
  return target.protocol === 'ssh'
    ? { path: '/api/pam/ssh/certificates', body: { targetSlug: target.slug, publicKey: publicKey.trim(), principals: [principal], ttlSeconds: minutes * 60 } }
    : { path: '/api/pam/rdp/tickets', body: { targetSlug: target.slug, principal } }
}

export function needsSecondFactor(error: unknown): boolean {
  return error instanceof ApiError && error.status === 403 && error.message === 'Additional verification is required'
}

/** The server answers in English here. */
export function issueError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) return '로그인이 끝났어요. 다시 로그인한 뒤 시도하세요.'
    if (error.status === 403) return '이 서버나 접속 계정을 쓸 권한이 없어요. 권한이 방금 바뀌었을 수 있으니 관리자에게 확인하세요.'
    if (error.status === 400) return '공개 키를 읽지 못했어요. ECDSA P-256 형식의 OpenSSH 공개 키인지 확인하세요.'
  }
  return '접속 권한을 받지 못했어요. 잠시 후 다시 시도하세요.'
}

export function fileBase(slug: string, serial: number | null): string {
  return serial === null ? slug : `${slug}-${serial}`
}

/** One argument for a shell: accounts may hold spaces, `$` and backslashes. */
const quoted = (value: string) => (/^[\w.@%+:/-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`)

export function sshCommand(target: Target, principal: string, base: string, ownKeyFile: boolean): string {
  // An IPv6 address is stored in brackets, which ssh does not take.
  const host = target.hostname.replace(/^\[(.*)\]$/, '$1')
  return `ssh -i ${ownKeyFile ? `${base}.pem` : '내_개인_키'} -o CertificateFile=${base}-cert.pub -p ${target.port} -l ${quoted(principal)} ${host}`
}
