import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FingerprintIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

type Status = { bound: false } | { bound: true; keyThumbprint: string; proofExpiresAt: string }

const DB_NAME = 'workpass-dbsc'
const STORE = 'keypairs'
const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' } as const
const statusKey = ['security', 'dbsc'] as const

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

const encodePart = (value: unknown) => base64url(new TextEncoder().encode(JSON.stringify(value)))

function openKeys(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => request.result.createObjectStore(STORE)
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

/** This browser's own key pair, made on first use. The private half cannot be read out of the browser. */
async function keyPair(): Promise<CryptoKeyPair> {
  const database = await openKeys()
  try {
    const existing = await new Promise<CryptoKeyPair | undefined>((resolve, reject) => {
      const request = database.transaction(STORE).objectStore(STORE).get('session')
      request.onsuccess = () => resolve(request.result as CryptoKeyPair | undefined)
      request.onerror = () => reject(request.error)
    })
    if (existing) return existing
    const pair = await crypto.subtle.generateKey(ECDSA, false, ['sign', 'verify'])
    await new Promise<void>((resolve, reject) => {
      const transaction = database.transaction(STORE, 'readwrite')
      transaction.objectStore(STORE).put(pair, 'session')
      transaction.oncomplete = () => resolve()
      transaction.onerror = () => reject(transaction.error)
    })
    return pair
  } finally {
    database.close()
  }
}

async function proofFor(challenge: string): Promise<string> {
  const pair = await keyPair()
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const head = encodePart({ typ: 'dbsc+jwt', alg: 'ES256', jwk })
  const body = encodePart({ jti: challenge, aud: location.origin, iat: Math.floor(Date.now() / 1000) })
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
  return `${head}.${body}.${base64url(new Uint8Array(signature))}`
}

async function loadStatus() {
  const status = await apiFetch<Status>('/api/security/dbsc/status')
  return status.bound ? { ...status, current: Date.parse(status.proofExpiresAt) > Date.now() } : status
}

/**
 * Ties this sign-in to a key only this browser has. The server records the check but does not turn anyone
 * away for a missing one (src/security/dbsc.ts, enforceHardwareBoundSession has no caller), so the texts
 * promise no more than that.
 */
export function DbscSection() {
  const queryClient = useQueryClient()
  const { data, isPending, error } = useQuery({ queryKey: statusKey, queryFn: loadStatus })
  const refresh = () => queryClient.invalidateQueries({ queryKey: statusKey })

  const bind = useMutation({
    mutationFn: async (action: 'register' | 'refresh') => {
      const { challenge } = await apiFetch<{ challenge: string }>('/api/security/dbsc/challenge', { method: 'POST' })
      await apiFetch(`/api/security/dbsc/${action}`, { method: 'POST', body: JSON.stringify({ proof: await proofFor(challenge) }) })
    },
    onSuccess: (_, action) => toast.success(action === 'register' ? '이 로그인을 이 브라우저에 연결했어요.' : '이 브라우저가 맞는지 다시 확인했어요.'),
    onError: (_, action) =>
      toast.error(action === 'register' ? '이 브라우저에 연결하지 못했어요.' : '확인하지 못했어요. 브라우저의 저장 데이터를 지웠다면 연결을 해제하고 다시 연결하세요.'),
    onSettled: refresh,
  })
  const unbind = useMutation({
    mutationFn: () => apiFetch('/api/security/dbsc/binding', { method: 'DELETE' }),
    onSuccess: () => toast.success('연결을 해제했어요. 로그인은 그대로예요.'),
    onError: () => toast.error('연결을 해제하지 못했어요.'),
    onSettled: refresh,
  })
  const busy = bind.isPending || unbind.isPending

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">이 브라우저에 로그인 연결 (DBSC)</h2>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>연결 상태를 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : isPending ? (
        <Skeleton className="h-16 rounded-lg" />
      ) : (
        <Item variant="outline">
          <ItemMedia variant="icon">
            <FingerprintIcon />
          </ItemMedia>
          <ItemContent className="min-w-56">
            <ItemTitle>
              지금 로그인
              <Badge variant={data.bound ? 'success' : 'outline'}>{data.bound ? '연결됨' : '연결 안 됨'}</Badge>
            </ItemTitle>
            <ItemDescription className="line-clamp-none break-keep">
              {data.bound
                ? data.current
                  ? `${formatDateTime(data.proofExpiresAt)}까지 이 브라우저로 확인된 상태예요.`
                  : `${formatDateTime(data.proofExpiresAt)}에 확인이 끝났어요. 로그인은 그대로 쓸 수 있어요.`
                : '이 브라우저만 가진 키로 지금 로그인이 여기서 쓰이고 있는지 확인해요. 지금은 확인 기록만 남기고, 확인이 없어도 접속을 막지는 않아요.'}
            </ItemDescription>
          </ItemContent>
          <ItemActions>
            <Button variant="outline" size="sm" disabled={busy} onClick={() => bind.mutate(data.bound ? 'refresh' : 'register')}>
              {bind.isPending ? <Spinner data-icon="inline-start" /> : null}
              {data.bound ? '다시 확인' : '연결하기'}
            </Button>
            {data.bound ? (
              <Button variant="destructive-ghost" size="sm" disabled={busy} onClick={() => unbind.mutate()}>
                연결 해제
              </Button>
            ) : null}
          </ItemActions>
        </Item>
      )}
    </section>
  )
}
