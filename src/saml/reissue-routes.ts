/**
 * Operator route that issues a well-formed self-signed certificate over the
 * SAML signing key the Worker is configured with, for deployments whose stored
 * certificate was made by the malformed saml:keygen output. The private key is
 * never extractable and never leaves WebCrypto: the public half is read from
 * the key's own PKCS#8 DER and proven by a signature check. Nothing is
 * configured or stored; the operator sets the returned PEM as
 * SAML_IDP_SIGNING_CERTIFICATE.
 */

import { Hono } from "hono";
import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { rejectUnlessMigrationAuthorized } from "../admin/migration-gate";
import { extractCertificateCommonName, extractRsaPublicKeyFromPkcs8Pem, isAcceptableCommonName } from "./certificates";
import { loadSamlIdpSigningMaterial } from "./protocol-routes";
import { buildSelfSignedCertificate } from "./x509-certificate";

export const SAML_CERTIFICATE_REISSUE_PATH = "/_internal/saml/reissue-certificate";

/** The answer every SAML endpoint gives when the signing material is not usable. */
const UNAVAILABLE = "SAML single sign-on is not available";
const FAILED = "SAML certificate reissue failed";
const BACKDATE_MS = 5 * 60_000;
const VALIDITY_DAYS = 1095;

export const samlCertificateReissueRoutes = new Hono<{ Bindings: Env }>();

samlCertificateReissueRoutes.post("/saml/reissue-certificate", async (context) => {
  const denied = await rejectUnlessMigrationAuthorized(context);
  if (denied) return denied;

  const env = context.env;
  const failed = (reason: string) => {
    console.error("SAML certificate reissue refused", { reason });
    return context.json({ error: FAILED }, 500);
  };
  try {
    const signing = await loadSamlIdpSigningMaterial(env);
    const certificate = env.SAML_IDP_SIGNING_CERTIFICATE;
    const privateKeyPem = env.SAML_IDP_SIGNING_PRIVATE_KEY;
    if (!signing || !certificate || !privateKeyPem) {
      return context.json({ error: UNAVAILABLE }, 503);
    }

    let commonName = extractCertificateCommonName(certificate);
    if (commonName === null) {
      const host = new URL(env.AUTH_BASE_URL).hostname;
      if (!isAcceptableCommonName(host)) return failed("no-usable-common-name");
      commonName = host;
    }
    const { modulus, exponent } = extractRsaPublicKeyFromPkcs8Pem(privateKeyPem);

    const now = new Date(Math.floor(Date.now() / 1000) * 1000);
    const notBefore = new Date(now.getTime() - BACKDATE_MS);
    const notAfter = new Date(now.getTime() + VALIDITY_DAYS * 24 * 60 * 60_000);
    if (notAfter.getUTCFullYear() >= 2050) return failed("validity-reaches-2050");

    const issued = await buildSelfSignedCertificate({
      modulus,
      exponent,
      privateKey: signing.privateKey,
      commonName,
      notBefore,
      notAfter,
    });

    // The certificate must be signed by the key it carries ...
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: base64Url(modulus), e: base64Url(exponent) },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, new Uint8Array(issued.signature), new Uint8Array(issued.tbs))) {
      return failed("self-signature-does-not-verify");
    }
    // ... and the Worker's own pairing check must accept it with the configured key.
    const replaced = await loadSamlIdpSigningMaterial({ ...env, SAML_IDP_SIGNING_CERTIFICATE: issued.pem });
    if (!replaced || replaced.certificate !== issued.pem) return failed("pairing-check-rejects-certificate");

    const sha256 = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(issued.der))));
    // Fail closed: a certificate nobody can later trace to a request is not handed out.
    await insertAuditEvent(env, {
      id: crypto.randomUUID(),
      actor_user_id: null,
      target_user_id: null,
      event_type: "admin.saml_certificate.reissued",
      outcome: "success",
      request_path: SAML_CERTIFICATE_REISSUE_PATH,
      event_context: { sha256, subject: commonName },
    });

    context.header("Cache-Control", "no-store");
    return context.json({
      certificate: issued.pem,
      sha256,
      subject: commonName,
      notBefore: notBefore.toISOString(),
      notAfter: notAfter.toISOString(),
    });
  } catch (error) {
    // Only the error class: nothing derived from the key or the request is logged.
    console.error("SAML certificate reissue failed", { name: error instanceof Error ? error.name : "UnknownError" });
    return context.json({ error: FAILED }, 500);
  }
});

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
