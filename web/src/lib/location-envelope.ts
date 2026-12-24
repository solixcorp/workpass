/**
 * The encrypted form a position is sent in ("WPL1"). The server's side, and the last word on every byte,
 * is src/security/location-envelope.ts; tests/web/location-envelope.test.ts opens these packets with it.
 *
 *   packet  version(1) challenge(16) client public key(65) iv(12) AES-256-GCM(frame)
 *   frame   magic(4) flags(1) sent(f64) fix(f64) lat(f64) lon(f64) accuracy(f64)
 *           altitude(f32) its accuracy(f32) heading(f32) speed(f32) id length(u16) id padding length(u8) padding
 *
 * Numbers are big-endian; one the browser does not know is NaN.
 */

export type LocationChallenge = { challengeId: string; publicKey: string }
export type Position = Pick<GeolocationPosition, 'timestamp'> & {
  coords: Pick<GeolocationCoordinates, 'latitude' | 'longitude' | 'accuracy'> &
    Partial<Pick<GeolocationCoordinates, 'altitude' | 'altitudeAccuracy' | 'heading' | 'speed'>>
}

/** Where a position does not come from a person's own browser. The server refuses both. */
type Source = {
  /** The browser is driven by a program (`navigator.webdriver`). */
  webdriver?: boolean
  /** The position was made by a script, not by the browser. */
  synthetic?: boolean
}

const MAGIC = [0x57, 0x50, 0x4c, 0x01]
const HAS_ALTITUDE = 0x01
const HAS_MOTION = 0x02
const WEBDRIVER = 0x04
const SYNTHETIC = 0x08
const ID_OFFSET = 63
const MAX_ID_BYTES = 256
const MIN_PADDING = 16
const MAX_PADDING = 64
const ECDH = { name: 'ECDH', namedCurve: 'P-256' }

const utf8 = (text: string) => new TextEncoder().encode(text)

function fromBase64url(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0))
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const joined = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    joined.set(part, offset)
    offset += part.length
  }
  return joined
}

/** The number, or NaN for one the browser does not know or that cannot be right: the server refuses those. */
const within = (value: number | null | undefined, min: number, max = Infinity) =>
  typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max ? value : NaN

function frameOf({ coords, timestamp }: Position, eventId: string | null, now: number, { webdriver, synthetic }: Source): Uint8Array<ArrayBuffer> {
  const id = utf8(eventId ?? '')
  if (id.length > MAX_ID_BYTES) throw new RangeError('The fingerprint event id is too long')
  // The length varies too, so that the size of a packet says nothing about what is in it.
  const padding = crypto.getRandomValues(new Uint8Array(MIN_PADDING + (crypto.getRandomValues(new Uint8Array(1))[0]! % (MAX_PADDING - MIN_PADDING + 1))))
  const height = [within(coords.altitude, -Infinity), within(coords.altitudeAccuracy, 0)]
  const motion = [within(coords.heading, 0, 360), within(coords.speed, 0, 400)]
  const anyOf = (values: number[]) => values.some((value) => !Number.isNaN(value))

  const head = new Uint8Array(ID_OFFSET)
  const view = new DataView(head.buffer)
  head.set(MAGIC)
  view.setUint8(
    4,
    (anyOf(height) ? HAS_ALTITUDE : 0) | (anyOf(motion) ? HAS_MOTION : 0) | (webdriver ? WEBDRIVER : 0) | (synthetic ? SYNTHETIC : 0),
  )
  ;[now, Number.isFinite(timestamp) ? timestamp : now, coords.latitude, coords.longitude, coords.accuracy].forEach((value, index) => view.setFloat64(5 + index * 8, value))
  ;[...height, ...motion].forEach((value, index) => view.setFloat32(45 + index * 4, value))
  view.setUint16(61, id.length)
  return concat(head, id, Uint8Array.of(padding.length), padding)
}

/** Seals one position for one challenge. Key pair, IV and padding are new every time. */
export async function sealPosition({
  position,
  fingerprintEventId,
  origin,
  challenge,
  now,
  source = {},
}: {
  position: Position
  fingerprintEventId: string | null
  /** This site's origin, as the server knows it. */
  origin: string
  challenge: LocationChallenge
  /** When it is sent, in milliseconds. */
  now: number
  source?: Source
}): Promise<Uint8Array<ArrayBuffer>> {
  const challengeId = fromBase64url(challenge.challengeId)
  const serverPublic = fromBase64url(challenge.publicKey)
  if (challengeId.length !== 16 || serverPublic.length !== 65) throw new Error('Invalid location challenge')

  const [own, server] = await Promise.all([
    crypto.subtle.generateKey(ECDH, false, ['deriveBits']),
    crypto.subtle.importKey('raw', serverPublic, ECDH, false, []),
  ])
  const clientPublic = new Uint8Array(await crypto.subtle.exportKey('raw', own.publicKey))
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: server }, own.privateKey, 256)
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: challengeId, info: concat(utf8(`workpass:location-proof:v1:${origin}`), clientPublic, serverPublic) },
    await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: concat(utf8(`WPL1|${origin}|/api/location/proof|`), challengeId), tagLength: 128 },
    key,
    frameOf(position, fingerprintEventId, now, source),
  )
  return concat(Uint8Array.of(0x01), challengeId, clientPublic, iv, new Uint8Array(sealed))
}
