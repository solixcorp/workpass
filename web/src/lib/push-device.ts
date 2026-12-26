import { queryOptions } from '@tanstack/react-query'
import { ApiError, apiFetch } from '@/lib/api'
import type { Delivery, DeviceKind, Via } from '@/lib/deliveries'
import type { DeviceBrowser, DeviceOs } from '../../../src/users/device'
import { isStandalone, thisBrowser } from '@/lib/approval-place'
import { pairingId, pairingReadMessage, type Round } from '../../../src/mfa/pairing-contract'

/**
 * This browser as an approval device. Its private key lives in IndexedDB as a key object the browser never
 * gives out, so a script in the page can at most use it, not copy it. Older versions kept a readable copy in
 * localStorage; `migrateKeys` moves those over, once.
 */

export type PushDevice = {
  id: string
  label: string
  createdAt: string
  lastUsedAt: string | null
  kind?: DeviceKind
  /** A phone or tablet: it approves. A computer enrolled before that rule is listed and approves nothing. */
  usable?: boolean
  os?: DeviceOs | null
  browser?: DeviceBrowser | null
  /** Registered in WorkPass added to an iPhone's home screen, whose storage is its own. */
  standalone?: boolean
  /** Notifications are on for it. */
  push?: boolean
  /** How it is told of a request, before any limit. */
  via?: Via[]
}
export type PushRequest = {
  id: string
  options: number[]
  nonce: string
  contextLabel: string
  createdAt: string
  expiresAt: string
  /** Where the sign-in comes from, as the sign-in history has it. Only for a session past its own second factor. */
  origin?: { device: string | null; location: { city: string | null; region: string | null; country: string | null } } | null
  deliveries?: Delivery[] | null
}
/** Where a browser is sent notifications, as `PushSubscription.toJSON()` has it. */
export type Subscription = { endpoint: string; keys: { p256dh: string; auth: string } }
type DevicesAnswer = { devices: PushDevice[]; notifications?: { publicKey: string } | null; now?: string }

export type KeyStore = {
  get(id: string): Promise<CryptoKey | undefined>
  put(id: string, key: CryptoKey): Promise<void>
  remove(id: string): Promise<void>
  ids(): Promise<string[]>
}

const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' } as const
const DB_NAME = 'workpass-push'
const STORE = 'device-keys'
const PAIRING_PREFIX = 'pairing:'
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
  ids: async () => (await run('readonly', (store) => store.getAllKeys())).map(String).filter((id) => !id.startsWith(PAIRING_PREFIX)),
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

/** A device enrolled before its kind and browser were kept says what it is, once, signed with its key. */
async function settle(device: PushDevice, clockOffset: number, keys: KeyStore): Promise<PushDevice> {
  try {
    const signedAt = Date.now() + clockOffset
    const signature = await signWithDevice(device.id, `workpass:push-details:v1:${device.id}:${signedAt}`, keys)
    const answer = await apiFetch<{ device: PushDevice }>(`/api/mfa/push/devices/${encodeURIComponent(device.id)}/details`, {
      method: 'POST', body: JSON.stringify({ signedAt, signature, touchPoints: navigator.maxTouchPoints ?? 0, standalone: isStandalone() }),
    })
    return answer.device
  } catch {
    return device
  }
}

/** 403 while the session still owes its second factor: then no device is named (the sign-in screen asks /offer). */
export const pushDevicesQuery = queryOptions({
  queryKey: ['push', 'devices'],
  queryFn: async () => {
    const [answer, local] = await Promise.all([apiFetch<DevicesAnswer>('/api/mfa/push/devices'), localDeviceIds()])
    const clockOffset = answer.now ? Date.parse(answer.now) - Date.now() : 0
    let { devices } = answer
    const held = devices.find((device) => local.includes(device.id))
    if (held && held.os === null) {
      const settled = await settle(held, clockOffset, browserKeys)
      devices = devices.map((device) => (device.id === settled.id ? settled : device))
    }
    return {
      devices,
      here: devices.find((device) => local.includes(device.id)) ?? null,
      /** The key browsers subscribe with; null while the server sends no notifications. */
      notifications: answer.notifications ?? null,
      /** How far this browser's clock is off the server's, for what it signs with a time. */
      clockOffset,
      /** The ids this browser holds keys for, whoever they belong to. */
      held: local,
    }
  },
  retry: (count, error) => !(error instanceof ApiError && error.status === 403) && count < 1,
})

/** Requests waiting for this person's answer. Only worth asking for on a browser that can answer. */
export const pushRequestsQuery = queryOptions({
  queryKey: ['push', 'requests'],
  queryFn: async () => (await apiFetch<{ challenges: PushRequest[] }>('/api/mfa/push/challenges/pending')).challenges,
  refetchInterval: 5_000,
  // Back to the app from elsewhere: asked at once.
  refetchOnWindowFocus: true,
})

/** The installed app, or an Android browser: the one place besides the app where a QR pairing may be finished (src/mfa/pairing-routes.ts). */
const mayPair = () => isStandalone() || thisBrowser().os === 'android'

type PreparedPairingKey = { privateKey: CryptoKey; publicKeyJwk: JsonWebKey; createdAt: number }
const pendingKey = (id: string) => run('readonly', (store) => store.get(PAIRING_PREFIX + id) as IDBRequest<PreparedPairingKey | undefined>)

/** Create and persist the key before claiming any pairing. Every caller for a pairing gets the same key. */
export async function preparePairingKey(id: string): Promise<JsonWebKey> {
  if (!pairingId.test(id) || !mayPair()) throw new Error('Open the pairing in the installed app')
  const existing = await pendingKey(id)
  if (existing) return existing.publicKeyJwk
  const pair = await crypto.subtle.generateKey(ECDSA, false, ['sign', 'verify'])
  const stored = { privateKey: pair.privateKey, publicKeyJwk: await crypto.subtle.exportKey('jwk', pair.publicKey), createdAt: Date.now() }
  try { await run('readwrite', (store) => store.add(stored, PAIRING_PREFIX + id)) }
  catch (error) {
    const concurrent = await pendingKey(id)
    if (concurrent) return concurrent.publicKeyJwk
    throw error
  }
  // Drop stale, unclaimed local keys. These records are separate from registered device keys.
  void run('readwrite', (store) => {
    const cursor = store.openCursor(IDBKeyRange.bound(PAIRING_PREFIX, `${PAIRING_PREFIX}\uffff`))
    cursor.onsuccess = () => {
      const row = cursor.result
      if (!row) return
      if ((row.value as PreparedPairingKey).createdAt < Date.now() - 60 * 60_000) row.delete()
      row.continue()
    }
    return cursor
  }).catch(() => undefined)
  return stored.publicKeyJwk
}

export async function signPairingRead(id: string, round: Round, code: string): Promise<string> {
  const key = await pendingKey(id)
  if (!key) throw new MissingKey('No key for this pairing')
  return base64url(new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, new TextEncoder().encode(pairingReadMessage(id, round, code)),
  )))
}

export async function forgetPairingKey(id: string): Promise<void> {
  await run('readwrite', (store) => store.delete(PAIRING_PREFIX + id))
}

/** The key is durable under the server's eventual device ID before the request is sent. */
export async function enrollThisBrowser(
  label: string,
  subscription: Subscription | null,
  id?: string,
): Promise<PushDevice> {
  if (!id || !pairingId.test(id)) throw new ApiError(403, 'Start device pairing from a computer', { reason: 'pairing_required' })
  if (!mayPair()) throw new ApiError(403, 'Open the installed app', { reason: 'standalone_required' })
  const prepared = await pendingKey(id)
  if (!prepared) throw new MissingKey('No key for this pairing')
  await browserKeys.put(id, prepared.privateKey)
  try {
    const { device } = await apiFetch<{ device: PushDevice }>('/api/mfa/push/devices', {
      method: 'POST', body: JSON.stringify({ pairingId: id, label, publicKeyJwk: prepared.publicKeyJwk,
        touchPoints: navigator.maxTouchPoints ?? 0, standalone: isStandalone(), ...(subscription ? { subscription } : {}) }),
    })
    await forgetPairingKey(id).catch(() => undefined)
    return device
  } catch (error) {
    // Another request may have committed the device. Preserve its local key even when its response was lost.
    if (error instanceof ApiError && error.status < 500 && (error.body as { reason?: unknown } | null)?.reason !== 'reused') {
      const confirmed = await apiFetch<{ state: string }>(`/api/mfa/push/pairings/${id}`).catch(() => null)
      if (confirmed && ['cancelled', 'failed', 'expired'].includes(confirmed.state)) await browserKeys.remove(id).catch(() => undefined)
    }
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

/** `text` signed with this browser's key for `deviceId`, as the server reads it (base64url, raw r||s). */
export async function signWithDevice(deviceId: string, text: string, keys: KeyStore = browserKeys): Promise<string> {
  const key = await keys.get(deviceId)
  if (!key) throw new MissingKey('No key for this device')
  return base64url(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(text))))
}

/** Turns a sign-in down from a browser that holds no key: any signed-in session past its own second factor may. */
export async function denyRequest(id: string): Promise<'denied'> {
  await apiFetch(`/api/mfa/push/challenges/${encodeURIComponent(id)}/respond`, { method: 'POST', body: JSON.stringify({ action: 'deny' }) })
  return 'denied'
}

/** Tells the phones and tablets of a sign-in again, under the same limits as the first time. */
export function resendRequest(id: string): Promise<{ deliveries: Delivery[] }> {
  return apiFetch(`/api/mfa/push/challenges/${encodeURIComponent(id)}/resend`, { method: 'POST', body: '{}' })
}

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
