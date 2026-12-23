import { createHash, createHmac, randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';

type RadiusAttribute = { type: number; value: Buffer };
export type RadiusRequest = { identifier: number; authenticator: Buffer; attributes: RadiusAttribute[] };

export function parseRadiusAccessRequest(packet: Uint8Array): RadiusRequest {
  const bytes = Buffer.from(packet);
  if (bytes.length < 20 || bytes[0] !== 1 || bytes.readUInt16BE(2) !== bytes.length || bytes.length > 4096) throw new Error('Invalid Access-Request');
  const attributes: RadiusAttribute[] = [];
  for (let offset = 20; offset < bytes.length;) {
    if (offset + 2 > bytes.length) throw new Error('Truncated attribute');
    const length = bytes[offset + 1]!;
    if (length < 2 || offset + length > bytes.length) throw new Error('Invalid attribute length');
    attributes.push({ type: bytes[offset]!, value: bytes.subarray(offset + 2, offset + length) }); offset += length;
  }
  return { identifier: bytes[1]!, authenticator: bytes.subarray(4, 20), attributes };
}

export function decryptRadiusPapPassword(encrypted: Uint8Array, secret: string, authenticator: Uint8Array): string {
  if (authenticator.length !== 16 || encrypted.length < 16 || encrypted.length > 128 || encrypted.length % 16) throw new Error('Invalid User-Password');
  const input = Buffer.from(encrypted), output = Buffer.alloc(input.length);
  let previous = Buffer.from(authenticator);
  for (let i = 0; i < input.length; i += 16) {
    const mask = createHash('md5').update(secret, 'utf8').update(previous).digest();
    for (let j = 0; j < 16; j++) output[i + j] = input[i + j]! ^ mask[j]!;
    previous = input.subarray(i, i + 16);
  }
  return output.subarray(0, output.indexOf(0) < 0 ? output.length : output.indexOf(0)).toString('utf8');
}

export function buildRadiusResponsePacket(request: RadiusRequest, secret: string, accepted: boolean, replyMessage = ''): Buffer {
  const message = Buffer.from(replyMessage, 'utf8');
  if (message.length > 253) throw new Error('Reply-Message too long');
  const attrs = message.length ? Buffer.concat([Buffer.from([18, message.length + 2]), message]) : Buffer.alloc(0);
  const header = Buffer.alloc(4); header[0] = accepted ? 2 : 3; header[1] = request.identifier; header.writeUInt16BE(20 + attrs.length, 2);
  const authenticator = createHash('md5').update(header).update(request.authenticator).update(attrs).update(secret, 'utf8').digest();
  return Buffer.concat([header, authenticator, attrs]);
}

if (import.meta.main) {
  const endpoint = process.env.RADIUS_GATEWAY_URL, nas = process.env.RADIUS_NAS_IDENTIFIER, secret = process.env.RADIUS_SHARED_SECRET;
  if (!endpoint || new URL(endpoint).protocol !== 'https:' || !nas || !secret) throw new Error('Set RADIUS_GATEWAY_URL (HTTPS), RADIUS_NAS_IDENTIFIER and RADIUS_SHARED_SECRET');
  const socket = createSocket('udp4');
  socket.on('message', async (packet, remote) => {
    try {
      const request = parseRadiusAccessRequest(packet);
      const usernames = request.attributes.filter(a => a.type === 1), passwords = request.attributes.filter(a => a.type === 2);
      if (usernames.length !== 1 || passwords.length !== 1) throw new Error('Missing or duplicate credentials');
      const username = usernames[0]!.value.toString('utf8'), passcode = decryptRadiusPapPassword(passwords[0]!.value, secret, request.authenticator);
      const callingStationId = request.attributes.find(a => a.type === 31)?.value.toString('utf8');
      const body = JSON.stringify({ username, passcode, callingStationId }), timestamp = String(Math.floor(Date.now() / 1000)), nonce = randomBytes(16).toString('hex');
      const signature = createHmac('sha256', secret).update(`${timestamp}.${nonce}.${body}`).digest('hex');
      const response = await fetch(new URL('/api/radius/authenticate', endpoint), { method: 'POST', headers: { 'content-type': 'application/json', 'x-radius-nas': nas, 'x-radius-timestamp': timestamp, 'x-radius-nonce': nonce, 'x-radius-signature': signature }, body, signal: AbortSignal.timeout(10000) });
      const result = await response.json() as { decision?: string };
      const accepted = response.ok && result.decision === 'Access-Accept';
      socket.send(buildRadiusResponsePacket(request, secret, accepted, accepted ? 'Authenticated' : 'Authentication failed'), remote.port, remote.address);
    } catch { /* Malformed packets and gateway failures are dropped. */ }
  });
  socket.bind(Number(process.env.RADIUS_PORT ?? 1812), process.env.RADIUS_BIND_ADDRESS ?? '127.0.0.1');
}
