const keyType = "ecdsa-sha2-nistp256";
export const openSshUserCertType = `${keyType}-cert-v01@openssh.com`;
const curve = "nistp256";
const ecdsa = { name: "ECDSA", namedCurve: "P-256" };
const signatureAlgorithm = { name: "ECDSA", hash: "SHA-256" };
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export function writeBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function writeUint32(value: number) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) throw new RangeError("Invalid SSH uint32");
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value);
  return bytes;
}

export function writeUint64(value: bigint | number) {
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new RangeError("Invalid SSH uint64");
  const integer = BigInt(value);
  if (integer < 0n || integer > 0xffffffffffffffffn) throw new RangeError("Invalid SSH uint64");
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, integer);
  return bytes;
}

export function writeString(value: string | Uint8Array) {
  const bytes = typeof value === "string" ? encoder.encode(value) : value;
  return writeBytes(writeUint32(bytes.length), bytes);
}

/** Encode an unsigned scalar as a canonical SSH mpint, including its length. */
export function encodeMpint(value: Uint8Array) {
  const start = value.findIndex((byte) => byte !== 0);
  if (start === -1) return writeString("");
  const magnitude = value.subarray(start);
  return writeString(magnitude[0]! >= 0x80 ? writeBytes(Uint8Array.of(0), magnitude) : magnitude);
}

function toBase64(bytes: Uint8Array) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value: string) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function publicKeyBlob(point: Uint8Array) {
  return writeBytes(writeString(keyType), writeString(curve), writeString(point));
}

export function jwkToOpenSshEcdsaPublicKey(jwk: JsonWebKey, comment?: string): string {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") throw new Error("Expected a P-256 JWK");
  const coordinates = [jwk.x, jwk.y].map((coordinate) => {
    if (!coordinate || !/^[A-Za-z0-9_-]{43}$/.test(coordinate)) throw new Error("Invalid P-256 coordinate");
    return fromBase64(coordinate.replace(/-/g, "+").replace(/_/g, "/"));
  });
  const blob = publicKeyBlob(writeBytes(Uint8Array.of(4), ...coordinates));
  return keyLine(keyType, blob, comment);
}

function keyLine(type: string, blob: Uint8Array, comment?: string) {
  if (comment && /[\r\n]/.test(comment)) throw new Error("Invalid SSH key comment");
  return `${type} ${toBase64(blob)}${comment ? ` ${comment}` : ""}`;
}

function readKeyLine(line: string, expectedType: string, maxLength: number) {
  if (line.length > maxLength) throw new Error("SSH key line is too long");
  const [type, base64] = line.trim().split(/[ \t]+/, 2);
  if (type !== expectedType || !base64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64) || /[\r\n]/.test(line.trim())) {
    throw new Error(`Expected an OpenSSH ${expectedType} key`);
  }
  return fromBase64(base64);
}

class SshReader {
  offset = 0;
  private readonly data: Uint8Array<ArrayBuffer>;

  constructor(data: Uint8Array<ArrayBuffer>) {
    this.data = data;
  }

  get done() { return this.offset === this.data.length; }

  read(length: number) {
    if (length > this.data.length - this.offset) throw new Error("Truncated SSH data");
    const value = this.data.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  uint32() {
    const bytes = this.read(4);
    return new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0);
  }

  uint64() {
    const bytes = this.read(8);
    return new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0);
  }

  string() { return this.read(this.uint32()); }
  text() { return decoder.decode(this.string()); }

  end() {
    if (!this.done) throw new Error("Unexpected trailing SSH data");
  }
}

async function importPoint(point: Uint8Array<ArrayBuffer>) {
  if (point.length !== 65 || point[0] !== 4) throw new Error("Invalid uncompressed P-256 point");
  return crypto.subtle.importKey("raw", point, ecdsa, false, ["verify"]);
}

export async function parseOpenSshEcdsaPublicKey(line: string) {
  const blob = readKeyLine(line, keyType, 4096);
  const reader = new SshReader(blob);
  if (reader.text() !== keyType || reader.text() !== curve) throw new Error("Invalid SSH key type or curve");
  const point = reader.string();
  reader.end();
  const key = await importPoint(point);
  return { blob, point, key };
}

function writeOptions(options: Record<string, string>) {
  return writeString(writeBytes(...Object.keys(options).sort().flatMap((name) => {
    const value = options[name]!;
    return [writeString(name), writeString(value ? writeString(value) : "")];
  })));
}

export async function signOpenSshUserCert(input: {
  userPublicKey: Awaited<ReturnType<typeof parseOpenSshEcdsaPublicKey>>;
  caPrivateJwk: JsonWebKey;
  serial: bigint | number;
  keyId: string;
  principals: string[];
  validAfter: bigint | number;
  validBefore: bigint | number;
  criticalOptions?: Record<string, string>;
  extensions?: Record<string, string>;
}) {
  if (input.principals.length === 0 || input.principals.some((principal) => !principal)) {
    throw new Error("At least one non-empty principal is required");
  }
  if (input.validAfter >= input.validBefore) throw new Error("Invalid certificate validity interval");
  const ca = await parseOpenSshEcdsaPublicKey(jwkToOpenSshEcdsaPublicKey(input.caPrivateJwk));
  const body = writeBytes(
    writeString(openSshUserCertType),
    writeString(crypto.getRandomValues(new Uint8Array(32))),
    writeString(curve), writeString(input.userPublicKey.point), writeUint64(input.serial), writeUint32(1),
    writeString(input.keyId), writeString(writeBytes(...input.principals.map(writeString))),
    writeUint64(input.validAfter), writeUint64(input.validBefore),
    writeOptions(input.criticalOptions ?? {}), writeOptions(input.extensions ?? { "permit-pty": "" }),
    writeString(""), writeString(ca.blob),
  );
  const key = await crypto.subtle.importKey("jwk", input.caPrivateJwk, ecdsa, false, ["sign"]);
  const raw = new Uint8Array(await crypto.subtle.sign(signatureAlgorithm, key, body));
  if (raw.length !== 64) throw new Error("Invalid WebCrypto ECDSA signature size");
  const scalars = writeBytes(encodeMpint(raw.subarray(0, 32)), encodeMpint(raw.subarray(32)));
  const signature = writeBytes(writeString(keyType), writeString(scalars));
  return keyLine(openSshUserCertType, writeBytes(body, writeString(signature)), input.keyId);
}

function readOptions(reader: SshReader) {
  const options = new SshReader(reader.string());
  const result = new Map<string, Uint8Array>();
  let previous = "";
  while (!options.done) {
    const name = options.text();
    if (name <= previous) throw new Error("Invalid SSH certificate option order");
    result.set(name, options.string());
    previous = name;
  }
  return result;
}

function readScalar(signature: SshReader) {
  const bytes = signature.string();
  if (!bytes.length || bytes[0]! >= 0x80 || (bytes[0] === 0 && (bytes[1] ?? 0) < 0x80)) {
    throw new Error("Invalid SSH ECDSA scalar");
  }
  const magnitude = bytes[0] === 0 ? bytes.subarray(1) : bytes;
  if (magnitude.length > 32) throw new Error("Invalid SSH ECDSA scalar length");
  const result = new Uint8Array(32);
  result.set(magnitude, 32 - magnitude.length);
  return result;
}

/** Verify the embedded signer against a pinned CA and return the signed certificate fields. */
export async function parseAndVerifyOpenSshUserCert(certLine: string, caPublicKeyLine: string) {
  const bytes = readKeyLine(certLine, openSshUserCertType, 65536);
  const ca = await parseOpenSshEcdsaPublicKey(caPublicKeyLine);
  const reader = new SshReader(bytes);
  if (reader.text() !== openSshUserCertType) throw new Error("Invalid SSH certificate type");
  const nonce = reader.string();
  if (reader.text() !== curve) throw new Error("Invalid SSH certificate curve");
  const point = reader.string();
  const serial = reader.uint64();
  const type = reader.uint32();
  if (type !== 1) throw new Error("Expected a user certificate");
  const keyId = reader.text();
  const principalReader = new SshReader(reader.string());
  const principals: string[] = [];
  while (!principalReader.done) principals.push(principalReader.text());
  const validAfter = reader.uint64();
  const validBefore = reader.uint64();
  const criticalOptions = readOptions(reader);
  const extensions = readOptions(reader);
  const reserved = reader.string();
  const signatureKey = reader.string();
  if (signatureKey.length !== ca.blob.length || !signatureKey.every((byte, index) => byte === ca.blob[index])) {
    throw new Error("SSH certificate signer does not match the trusted CA");
  }
  const signedBody = bytes.subarray(0, reader.offset);
  const signature = new SshReader(reader.string());
  reader.end();
  if (signature.text() !== keyType) throw new Error("Invalid SSH signature algorithm");
  const scalars = new SshReader(signature.string());
  signature.end();
  const raw = writeBytes(readScalar(scalars), readScalar(scalars));
  scalars.end();
  if (!await crypto.subtle.verify(signatureAlgorithm, ca.key, raw, signedBody)) throw new Error("Invalid SSH certificate signature");
  await importPoint(point);
  return { nonce, curve, point, serial, type, keyId, principals, validAfter, validBefore, criticalOptions, extensions, reserved, signatureKey };
}
