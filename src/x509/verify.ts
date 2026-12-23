type Node = { tag: number; bytes: Uint8Array; value: Uint8Array };
const text = new TextDecoder('utf-8', { fatal: true });
const enc = new TextEncoder();
function node(data: Uint8Array, offset = 0): [Node, number] {
  const start = offset;
  if (offset + 2 > data.length) throw new Error('Invalid DER');
  const tag = data[offset++]!;
  let length = data[offset++]!;
  if (length & 128) {
    const n = length & 127;
    if (!n || n > 4 || offset + n > data.length || data[offset] === 0) throw new Error('Invalid DER length');
    length = 0;
    for (let i = 0; i < n; i++) length = length * 256 + data[offset++]!;
    if (length < 128) throw new Error('Invalid DER length');
  }
  if (offset + length > data.length) throw new Error('Truncated DER');
  return [{ tag, bytes: data.slice(start, offset + length), value: data.slice(offset, offset + length) }, offset + length];
}
function children(n: Node): Node[] {
  const result: Node[] = []; let offset = 0;
  while (offset < n.value.length) { const [child, end] = node(n.value, offset); result.push(child); offset = end; }
  return result;
}
function one(data: Uint8Array, tag: number): Node {
  const [n, end] = node(data); if (n.tag !== tag || end !== data.length) throw new Error('Invalid DER structure'); return n;
}
function oid(n: Node): string {
  if (n.tag !== 6 || !n.value.length) throw new Error('Invalid OID');
  const values: number[] = []; let v = 0;
  for (const b of n.value) { v = v * 128 + (b & 127); if (!Number.isSafeInteger(v)) throw new Error('Invalid OID'); if (!(b & 128)) { values.push(v); v = 0; } }
  if (n.value[n.value.length - 1]! & 128 || !values.length) throw new Error('Invalid OID');
  const first = values.shift()!; return [Math.min(2, Math.floor(first / 40)), first < 80 ? first % 40 : first - 80, ...values].join('.');
}
function name(n: Node): { dn: string; email?: string } {
  if (n.tag !== 48) throw new Error('Invalid name');
  let email: string | undefined;
  const dn = children(n).map(set => {
    if (set.tag !== 49) throw new Error('Invalid name');
    return children(set).map(attr => {
      const [o, value, ...extra] = children(attr); if (attr.tag !== 48 || !o || !value || extra.length) throw new Error('Invalid name');
      const id = oid(o); const label = ({ '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '1.2.840.113549.1.9.1': 'emailAddress' } as Record<string,string>)[id] ?? id;
      let valueText: string;
      if (value.tag === 30) { if (value.value.length % 2) throw new Error('Invalid name'); valueText = new TextDecoder('utf-16be', { fatal: true }).decode(value.value); }
      else if ([12, 19, 20, 22].includes(value.tag)) valueText = text.decode(value.value);
      else throw new Error('Unsupported name encoding');
      if (label === 'emailAddress') email = valueText;
      return `${label}=${valueText.replace(/([\\,+="<>;])/g, '\\$1')}`;
    }).join('+');
  }).join(',');
  return { dn, email };
}
function date(n: Node): Date {
  const s = text.decode(n.value); let iso: string;
  if (n.tag === 23 && /^\d{12}Z$/.test(s)) iso = `${Number(s.slice(0,2)) >= 50 ? '19' : '20'}${s}`;
  else if (n.tag === 24 && /^\d{14}Z$/.test(s)) iso = s;
  else throw new Error('Invalid certificate time');
  const d = new Date(`${iso.slice(0,4)}-${iso.slice(4,6)}-${iso.slice(6,8)}T${iso.slice(8,10)}:${iso.slice(10,12)}:${iso.slice(12,14)}Z`);
  if (!Number.isFinite(d.getTime()) || d.toISOString().slice(0,19).replace(/[-:T]/g,'') !== iso.slice(0,14)) throw new Error('Invalid certificate time');
  return d;
}
function pemBytes(pem: string): Uint8Array {
  if (pem.length > 100000) throw new Error('Certificate too large');
  const m = /^\s*-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*$/.exec(pem);
  if (!m) throw new Error('Invalid certificate PEM');
  return Uint8Array.from(atob(m[1]!.replace(/\s/g,'')), c => c.charCodeAt(0));
}
const supported = new Set(['1.2.840.113549.1.1.11','1.2.840.113549.1.1.12','1.2.840.10045.4.3.2','1.2.840.10045.4.3.3']);
export function parseX509Certificate(pem: string) {
  const der = pemBytes(pem); const root = children(one(der, 48));
  if (root.length !== 3 || root[0]!.tag !== 48 || root[1]!.tag !== 48 || root[2]!.tag !== 3 || root[2]!.value[0] !== 0) throw new Error('Invalid certificate');
  const parts = children(root[0]!); let i = parts[0]?.tag === 160 ? 1 : 0;
  const serial = parts[i++]!; const innerAlg = parts[i++]!; const issuer = parts[i++]!; const validity = parts[i++]!; const subject = parts[i++]!; const spki = parts[i++]!;
  if (!serial || serial.tag !== 2 || !serial.value.length || serial.value[0]! & 128 || !innerAlg || !issuer || !validity || !subject || !spki || spki.tag !== 48) throw new Error('Invalid certificate fields');
  const algorithm = oid(children(root[1]!)[0]!);
  if (!supported.has(algorithm) || oid(children(innerAlg)[0]!) !== algorithm) throw new Error('Unsupported signature algorithm');
  const dates = children(validity); if (validity.tag !== 48 || dates.length !== 2) throw new Error('Invalid validity');
  const subjectName = name(subject); const issuerName = name(issuer);
  let ca = false; let basicPresent = false; let email: string | undefined; let upn: string | undefined; let eku: string[] | undefined; let keyUsage: number | undefined;
  const seen = new Set<string>();
  for (const part of parts.slice(i)) {
    if (part.tag !== 163) continue;
    const list = children(one(part.value,48));
    for (const ext of list) {
      const fields = children(ext); if (ext.tag !== 48 || fields.length < 2 || fields.length > 3) throw new Error('Invalid extension');
      const id = oid(fields[0]!); if (seen.has(id)) throw new Error('Duplicate extension'); seen.add(id);
      const critical = fields.length === 3 && fields[1]!.tag === 1 && fields[1]!.value.length === 1 && fields[1]!.value[0] === 255;
      const value = fields.at(-1)!; if (value.tag !== 4 || (fields.length === 3 && fields[1]!.tag !== 1)) throw new Error('Invalid extension');
      if (id === '2.5.29.19') { basicPresent = true; const f = children(one(value.value,48)); ca = f[0]?.tag === 1 && f[0].value.length === 1 && f[0].value[0] === 255; }
      else if (id === '2.5.29.15') { const bits = one(value.value,3).value; if (bits.length < 2 || bits[0]! > 7) throw new Error('Invalid key usage'); keyUsage = bits[1]; }
      else if (id === '2.5.29.37') eku = children(one(value.value,48)).map(oid);
      else if (id === '2.5.29.17') {
        for (const general of children(one(value.value,48))) {
          if (general.tag === 129 && !email) email = text.decode(general.value);
          if (general.tag === 160) { const other = children(general); if (other.length === 2 && oid(other[0]!) === '1.3.6.1.4.1.311.20.2.3' && other[1]!.tag === 160) upn = text.decode(one(other[1]!.value,12).value); }
        }
      } else if (critical) throw new Error('Unsupported critical extension');
    }
  }
  const serialHex = Array.from(serial.value, b => b.toString(16).padStart(2,'0')).join('').replace(/^(?:00)+(?=.)/, '').toUpperCase();
  return { der, tbs: root[0]!.bytes, signature: root[2]!.value.slice(1), algorithm, serialHex, issuerDn: issuerName.dn, subjectDn: subjectName.dn, notBefore: date(dates[0]!), notAfter: date(dates[1]!), spki: spki.bytes, ca, basicPresent, keyUsage, eku, email: email ?? upn ?? subjectName.email };
}
function ecdsaSignature(sig: Uint8Array, size: number): Uint8Array {
  const ints = children(one(sig,48)); if (ints.length !== 2) throw new Error('Invalid ECDSA signature');
  const raw = new Uint8Array(size * 2);
  ints.forEach((n,i) => { if (n.tag !== 2 || !n.value.length || n.value[0]! & 128) throw new Error('Invalid ECDSA integer'); let v = n.value; if (v.length > 1 && v[0] === 0) v = v.slice(1); if (v.length > size) throw new Error('Invalid ECDSA integer'); raw.set(v, i * size + size - v.length); });
  return raw;
}
export async function verifyClientCertificateAgainstAnchor(leafPem: string, anchorPem: string, revokedSerials: string[], now = new Date()) {
  const leaf = parseX509Certificate(leafPem); const anchor = parseX509Certificate(anchorPem);
  if (!Number.isFinite(now.getTime()) || now < anchor.notBefore || now > anchor.notAfter || now < leaf.notBefore || now > leaf.notAfter) throw new Error('Certificate expired or not yet valid');
  if (!anchor.ca && (anchor.basicPresent || anchor.subjectDn !== anchor.issuerDn)) throw new Error('Anchor is not a CA');
  if (anchor.keyUsage !== undefined && !(anchor.keyUsage & 4)) throw new Error('Anchor cannot sign certificates');
  if (leaf.ca || (leaf.keyUsage !== undefined && !(leaf.keyUsage & 128)) || (leaf.eku && !leaf.eku.includes('1.3.6.1.5.5.7.3.2') && !leaf.eku.includes('2.5.29.37.0'))) throw new Error('Certificate is not valid for client authentication');
  if (revokedSerials.some(s => s.replace(/[:\s]/g,'').replace(/^(?:00)+(?=.)/,'').toUpperCase() === leaf.serialHex)) throw new Error('Certificate revoked');
  if (leaf.issuerDn !== anchor.subjectDn) throw new Error('Certificate issuer mismatch');
  const alg = children(one(anchor.spki,48))[0]!; const algParts = children(alg); const keyOid = oid(algParts[0]!);
  const rsa = leaf.algorithm.startsWith('1.2.840.113549.1.1.'); const hash = leaf.algorithm.endsWith('.12') || leaf.algorithm.endsWith('.3.3') ? 'SHA-384' : 'SHA-256';
  let key: CryptoKey; let signature: Uint8Array = leaf.signature;
  if (rsa && keyOid === '1.2.840.113549.1.1.1') key = await crypto.subtle.importKey('spki', new Uint8Array(anchor.spki), { name:'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
  else if (!rsa && keyOid === '1.2.840.10045.2.1' && algParts[1]) {
    const curveOid = oid(algParts[1]); const curve = curveOid === '1.2.840.10045.3.1.7' ? 'P-256' : curveOid === '1.3.132.0.34' ? 'P-384' : null;
    if (!curve) throw new Error('Unsupported curve');
    key = await crypto.subtle.importKey('spki', new Uint8Array(anchor.spki), { name:'ECDSA', namedCurve:curve }, false, ['verify']); signature = ecdsaSignature(signature, curve === 'P-256' ? 32 : 48);
  } else throw new Error('Unsupported issuer key');
  if (!await crypto.subtle.verify(rsa ? { name:'RSASSA-PKCS1-v1_5' } : { name:'ECDSA', hash }, key, new Uint8Array(signature), new Uint8Array(leaf.tbs))) throw new Error('Invalid certificate signature');
  if (!leaf.email || !/^[^@\s]+@[^@\s]+$/.test(leaf.email)) throw new Error('Certificate has no valid email');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(leaf.der)));
  return { fingerprintSha256: Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase(), thumbprintBase64Url: btoa(String.fromCharCode(...digest)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''), serialHex:leaf.serialHex, subjectDn:leaf.subjectDn, email:leaf.email.trim().toLowerCase() };
}
export async function extractPresentedClientCertPem(request: Request, mtlsProxySecret?: string): Promise<string | null> {
  const tls = (request as Request & { cf?: { tlsClientAuth?: { certPresented?: string; certPem?: string } } }).cf?.tlsClientAuth;
  if (tls?.certPresented === '1' && tls.certPem) return tls.certPem;
  const value = request.headers.get('X-Client-Cert-Pem'); const sig = request.headers.get('X-Client-Cert-Sig');
  if (!mtlsProxySecret || !value || value.length > 100000 || !sig) return null;
  try {
    const signature = /^[a-f\d]{64}$/i.test(sig) ? Uint8Array.from(sig.match(/../g)!, x => parseInt(x,16)) : Uint8Array.from(atob(sig.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey('raw',enc.encode(mtlsProxySecret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    if (signature.length !== 32 || !await crypto.subtle.verify('HMAC',key,signature,enc.encode(value))) return null;
    return value.includes('%') ? decodeURIComponent(value) : value.includes('-----BEGIN') ? value : atob(value);
  } catch { return null; }
}
