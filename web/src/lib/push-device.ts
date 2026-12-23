import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

/**
 * This browser as an approval device. Its private key lives in IndexedDB as a key object the browser never
 * gives out, so a script in the page can at most use it, not copy it. Older versions kept a readable copy in
 * localStorage; `migrateKeys` moves those over, once.
 */

export type PushDevice = { id: string; label: string; createdAt: string; lastUsedAt: string | null }
export type PushRequest = { id: string; options: number[]; nonce: string; contextLabel: string; createdAt: string; expiresAt: string }

export type KeyStore = {
  get(id: string): Promise<CryptoKey | undefined>
  put(id: string, key: CryptoKey): Promise<void>
  remove(id: string): Promise<void>
  ids(): Promise<string[]>
}

const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' } as const
const DB_NAME = 'workpass-push'
const STORE = 'device-keys'
/** Where the readable copies were. */
export const OLD_PREFIX = 'workpass:push-device-key:'

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => request.result.createObjectStore(STORE)
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

async function run<T>(mode: IDBTransactionMode, work: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const database = await openDatabase()
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = database.transaction(STORE, mode)
      const request = work(transaction.objectStore(STORE))
      // Only a finished transaction is really stored.
      transaction.oncomplete = () => resolve(request.result)
      transaction.onerror = () => reject(transaction.error)
      transaction.onabort = () => reject(transaction.error)
    })
  } finally {
    database.close()
  }
}

const browserKeys: KeyStore = {
  get: (id) => run('readonly', (store) => store.get(id) as IDBRequest<CryptoKey | undefined>),
  put: async (id, key) => void (await run('readwrite', (store) => store.put(key, id))),
  remove: async (id) => void (await run('readwrite', (store) => store.delete(id))),
  ids: async () => (await run('readonly', (store) => store.getAllKeys())).map(String),
}

type OldStorage = Pick<Storage, 'getItem' | 'removeItem' | 'key'> & { readonly length: number }

/** Moves readable keys into the store. A copy goes away only once the new one is there; one that cannot be read is dropped. */
export async function migrateKeys(old: OldStorage, keys: KeyStore): Promise<void> {
  const names = Array.from({ length: old.length }, (_, index) => old.key(index)).filter((name) => name?.startsWith(OLD_PREFIX)) as string[]
  for (const name of names) {
    let key: CryptoKey
    try {
      key = await crypto.subtle.importKey('jwk', JSON.parse(old.getItem(name) ?? ''), ECDSA, false, ['sign'])
    } catch {
      old.removeItem(name)
      continue
    }
    await keys.put(name.slice(OLD_PREFIX.length), key)
    old.removeItem(name)
  }
}

let migrated: Promise<void> | null = null

/** The enrolled devices this browser holds a key for, whoever they belong to. Empty when it cannot store any. */
export async function localDeviceIds(): Promise<string[]> {
  try {
    migrated ??= migrateKeys(localStorage, browserKeys)
    await migrated
    return await browserKeys.ids()
  } catch {
    migrated = null
    return []
  }
}

export const pushDevicesQuery = queryOptions({
  queryKey: ['push', 'devices'],
  queryFn: async () => {
    const [{ devices }, local] = await Promise.all([apiFetch<{ devices: PushDevice[] }>('/api/mfa/push/devices'), localDeviceIds()])
    return { devices, here: devices.find((device) => local.includes(device.id)) ?? null }
  },
})

/** Requests waiting for this person's answer. Only worth asking for on a browser that can answer. */
export const pushRequestsQuery = queryOptions({
  queryKey: ['push', 'requests'],
  queryFn: async () => (await apiFetch<{ challenges: PushRequest[] }>('/api/mfa/push/challenges/pending')).challenges,
  refetchInterval: 5_000,
})

/** Registers this browser. If its key cannot be kept, the registration is taken back: it could never answer. */
export async function enrollThisBrowser(label: string, keys: KeyStore = browserKeys): Promise<void> {
  const pair = await crypto.subtle.generateKey(ECDSA, false, ['sign', 'verify'])
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const { device } = await apiFetch<{ device: PushDevice }>('/api/mfa/push/devices', { method: 'POST', body: JSON.stringify({ label, publicKeyJwk }) })
  try {
    await keys.put(device.id, pair.privateKey)
  } catch (error) {
    await apiFetch(`/api/mfa/push/devices/${encodeURIComponent(device.id)}`, { method: 'DELETE' })
    throw error
  }
}

export async function revokeDevice(id: string, keys: KeyStore = browserKeys): Promise<void> {
  await apiFetch(`/api/mfa/push/devices/${encodeURIComponent(id)}`, { method: 'DELETE' })
  // Without the registration the key opens nothing; failing to clear it is no failure of the removal.
  await keys.remove(id).catch(() => undefined)
}

/** What the device signs: the server checks exactly this text. `null` turns the request down. */
export function answerText(request: Pick<PushRequest, 'id' | 'nonce'>, number: number | null): string {
  return `workpass:push:v1:${request.id}:${number === null ? 'deny' : 'approve'}:${number ?? 'deny'}:${request.nonce}`
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export class MissingKey extends Error {}

/** Answers with this browser's key. A wrong number turns the request down as well; the server says which it was. */
export async function answerRequest(deviceId: string, request: PushRequest, number: number | null, keys: KeyStore = browserKeys): Promise<'approved' | 'denied'> {
  const key = await keys.get(deviceId)
  if (!key) throw new MissingKey('No key for this device')
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(answerText(request, number)))
  const { status } = await apiFetch<{ status: 'approved' | 'denied' }>(`/api/mfa/push/challenges/${encodeURIComponent(request.id)}/respond`, {
    method: 'POST',
    body: JSON.stringify({
      deviceId,
      action: number === null ? 'deny' : 'approve',
      ...(number === null ? {} : { selectedNumber: number }),
      signature: base64url(new Uint8Array(signature)),
    }),
  })
  return status
}
