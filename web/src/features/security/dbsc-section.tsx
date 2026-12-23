import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRoundIcon, ShieldCheckIcon, UnlinkIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { apiFetch } from '@/lib/api'

type Status = { bound: boolean; keyThumbprint?: string; proofExpiresAt?: string }
const DB_NAME = 'workpass-dbsc'
const STORE = 'keypairs'
function base64url(bytes: Uint8Array) { let raw = ''; for (const byte of bytes) raw += String.fromCharCode(byte); return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '') }
function openKeys(): Promise<IDBDatabase> { return new Promise((resolve, reject) => { const request = indexedDB.open(DB_NAME, 1); request.onupgradeneeded = () => request.result.createObjectStore(STORE); request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error) }) }
async function keyPair(): Promise<CryptoKeyPair> {
  const db = await openKeys()
  const existing = await new Promise<CryptoKeyPair | undefined>((resolve, reject) => { const request = db.transaction(STORE).objectStore(STORE).get('session'); request.onsuccess = () => resolve(request.result as CryptoKeyPair | undefined); request.onerror = () => reject(request.error) })
  if (existing) { db.close(); return existing }
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  await new Promise<void>((resolve, reject) => { const tx = db.transaction(STORE, 'readwrite'); tx.objectStore(STORE).put(pair, 'session'); tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error) })
  db.close(); return pair
}
async function proofFor(challenge: string): Promise<string> {
  const pair = await keyPair(); const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const head = base64url(new TextEncoder().encode(JSON.stringify({ typ: 'dbsc+jwt', alg: 'ES256', jwk })))
  const body = base64url(new TextEncoder().encode(JSON.stringify({ jti: challenge, aud: location.origin, iat: Math.floor(Date.now() / 1000) })))
  const input = `${head}.${body}`; const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(input))
  return `${input}.${base64url(new Uint8Array(sig))}`
}

/** Hardware backed session proof management for the current browser profile. */
export function DbscSection() {
  const client = useQueryClient()
  const status = useQuery({ queryKey: ['security', 'dbsc'], queryFn: () => apiFetch<Status>('/api/security/dbsc/status') })
  const update = useMutation({
    mutationFn: async (action: 'register' | 'refresh') => {
      const { challenge } = await apiFetch<{ challenge: string }>('/api/security/dbsc/challenge', { method: 'POST' })
      return apiFetch<Status>(`/api/security/dbsc/${action}`, { method: 'POST', body: JSON.stringify({ proof: await proofFor(challenge) }) })
    },
    onSuccess: async () => { await client.invalidateQueries({ queryKey: ['security', 'dbsc'] }); toast.success('기기 결합 세션을 갱신했어요.') },
    onError: () => toast.error('기기 결합 세션을 설정하지 못했어요.'),
  })
  const unbind = useMutation({ mutationFn: () => apiFetch('/api/security/dbsc/binding', { method: 'DELETE' }), onSuccess: async () => { await client.invalidateQueries({ queryKey: ['security', 'dbsc'] }); toast.success('기기 결합을 해제했어요.') }, onError: () => toast.error('기기 결합을 해제하지 못했어요.') })
  return <section className="flex flex-col gap-3"><div><h2 className="text-md font-semibold tracking-[-0.01em] text-ink">기기 결합 세션</h2><p className="text-[13px] text-ink-2">이 브라우저의 비추출 키로 세션 증명을 보호해요. 키는 브라우저의 IndexedDB에 저장돼요.</p></div>{status.error ? <Alert variant="destructive"><AlertDescription>기기 결합 상태를 불러오지 못했어요.</AlertDescription></Alert> : null}{status.data?.bound ? <Alert><ShieldCheckIcon /><AlertDescription>이 세션은 기기에 결합돼 있어요. 증명 만료: {status.data.proofExpiresAt ? new Date(status.data.proofExpiresAt).toLocaleString() : '—'}</AlertDescription></Alert> : null}<div className="flex flex-wrap gap-2"><Button disabled={update.isPending || status.isPending} onClick={() => update.mutate(status.data?.bound ? 'refresh' : 'register')}><KeyRoundIcon data-icon="inline-start" />{status.data?.bound ? '증명 갱신' : '이 기기에 결합'}</Button>{status.data?.bound ? <Button variant="outline" disabled={unbind.isPending} onClick={() => unbind.mutate()}><UnlinkIcon data-icon="inline-start" />결합 해제</Button> : null}</div></section>
}
