import { OpaqueClient, ScryptMemHardFn, type Config, type KE2 } from "@cloudflare/opaque-ts";
import { proofOf, type NameProof } from "./opaque-name-client";

const text = new TextEncoder();
const info = text.encode("WorkPass OPAQUE login alias v1");
const identityBytes = 1024;
const nonceBytes = 12;

async function aliasKey(material: Uint8Array) {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(material), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info }, key,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

const additionalData = (login: string, transcriptId: string) => text.encode(JSON.stringify([login, transcriptId]));

/** Password-protected enrollment identity, with the same wire length for known and unknown accounts. */
export async function sealLoginHint(material: Uint8Array, identity: string, login: string, transcriptId: string) {
  const plaintext = new Uint8Array(identityBytes + 2);
  const encoded = text.encode(identity);
  new DataView(plaintext.buffer).setUint16(0, encoded.length);
  plaintext.set(encoded, 2);
  const iv = crypto.getRandomValues(new Uint8Array(nonceBytes));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: additionalData(login, transcriptId) },
    await aliasKey(material), plaintext));
  const message = new Uint8Array(iv.length + sealed.length);
  message.set(iv);
  message.set(sealed, iv.length);
  return message;
}

/** Keep the library's authentication exchange and recover the alias only with the right password. */
export function opaqueLoginClient(config: Config) {
  let lastInput: Uint8Array | undefined;
  let lastOutput: Uint8Array | undefined;
  const client = new OpaqueClient(config, { name: ScryptMemHardFn.name, harden(input) {
    if (lastInput && lastOutput && input.every((byte, i) => byte === lastInput![i])) return lastOutput;
    lastInput = new Uint8Array(input);
    lastOutput = ScryptMemHardFn.harden(input);
    return lastOutput;
  } });
  let proof: NameProof | null = null;
  return {
    async start(password: string) {
      const ke1 = await client.authInit(password);
      proof = ke1 instanceof Error ? null : proofOf(client, ke1);
      return ke1;
    },
    /** The KE1's blind and blinded password: records for further names are made from them after this sign-in (src/auth/opaque-name-client.ts). */
    proof: () => proof,
    async finish(ke2: KE2, origin: string, login: string, transcriptId: string, hint?: Uint8Array) {
      try {
        const first = await client.authFinish(ke2, origin, login).catch(() => new Error("OPAQUE proof failed"));
        if (!(first instanceof Error) || !hint || !lastInput || !lastOutput) return first;
        // The library passes the finalized OPRF output to its memory-hard function.
        // Reuse its documented masking key derivation for private login metadata.
        const stretched = new Uint8Array(lastInput.length + lastOutput.length);
        stretched.set(lastInput);
        stretched.set(lastOutput, lastInput.length);
        const secret = await config.kdf.extract(new Uint8Array(config.hash.Nh), stretched);
        const maskingKey = await config.kdf.expand(secret, text.encode("MaskingKey"), config.hash.Nh);
        if (hint.length !== nonceBytes + identityBytes + 2 + 16) return first;
        const iv = new Uint8Array(hint.subarray(0, nonceBytes));
        const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: additionalData(login, transcriptId) },
          await aliasKey(maskingKey), new Uint8Array(hint.subarray(nonceBytes)));
        const length = new DataView(opened).getUint16(0);
        if (!length || length > identityBytes) return first;
        const identity = new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(opened, 2, length));
        return await client.authFinish(ke2, origin, identity);
      } catch {
        return new Error("OPAQUE proof failed");
      } finally {
        lastInput?.fill(0);
        lastOutput?.fill(0);
        lastInput = lastOutput = undefined;
      }
    },
  };
}
