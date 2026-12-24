import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDownIcon, FingerprintIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { Row, ROW_BUTTON, RowMenu, Rows } from './row'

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
    <details className="group">
      <summary className="flex min-h-8 w-fit cursor-pointer list-none items-center gap-1.5 text-[13px] text-ink-2 max-md:min-h-10 [&::-webkit-details-marker]:hidden">
        <ChevronDownIcon aria-hidden="true" className="size-3.5 -rotate-90 group-open:rotate-0" />
        고급 설정
      </summary>
      <div className="pt-2">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>연결 상태를 불러오지 못했어요.</AlertDescription>
          </Alert>
        ) : isPending ? (
          <Skeleton className="h-16 rounded-lg" />
        ) : (
          <Rows>
            <Row
              icon={FingerprintIcon}
              title={
                <>
                  이 브라우저에 로그인 연결 <span className="font-normal text-ink-3">DBSC</span>
                </>
              }
              hint={
                data.bound
                  ? data.current
                    ? `${formatDateTime(data.proofExpiresAt)}까지 이 브라우저로 확인됐어요.`
                    : `${formatDateTime(data.proofExpiresAt)}에 확인이 끝났어요. 로그인은 그대로예요.`
                  : '지금 로그인이 이 브라우저에서 쓰이는지 기록만 해요. 접속을 막지는 않아요.'
              }
              actions={
                <>
                  <Button variant="outline" size="sm" className={ROW_BUTTON} disabled={busy} onClick={() => bind.mutate(data.bound ? 'refresh' : 'register')}>
                    {bind.isPending ? <Spinner data-icon="inline-start" /> : null}
                    {data.bound ? '다시 확인' : '연결하기'}
                  </Button>
                  {data.bound ? (
                    <RowMenu label="로그인 연결" disabled={busy}>
                      <DropdownMenuItem variant="destructive" onSelect={() => unbind.mutate()}>
                        연결 해제
                      </DropdownMenuItem>
                    </RowMenu>
                  ) : null}
                </>
              }
            />
          </Rows>
        )}
      </div>
    </details>
  )
}
