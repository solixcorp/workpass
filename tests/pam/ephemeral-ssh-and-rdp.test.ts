import { expect, test } from "bun:test";
import { Hono } from "hono";
import { spawnSync } from "node:child_process";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import {
  encodeMpint, jwkToOpenSshEcdsaPublicKey, openSshUserCertType, parseAndVerifyOpenSshUserCert,
  parseOpenSshEcdsaPublicKey, writeBytes, writeString,
} from "../../src/pam/openssh-cert";
import { pamAdminRoutes, pamUserAndBastionRoutes } from "../../src/pam/routes";
import { cleanupPamState } from "../../src/pam/schema";
import { bindSessionNetwork } from "../../src/security/session-geo-binding";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";

const router = new Hono<{ Bindings: Env }>();
router.route("/api/admin", pamAdminRoutes);
router.route("/", pamUserAndBastionRoutes);
const secret = "test-bastion-secret-with-at-least-32-characters";
const groupId = "pam-operators";
const userEmail = "operator@pam.test";
const sshTarget = {
  slug: "ssh-host", name: "SSH host", protocol: "ssh", hostname: "ssh.example.test", port: 2222,
  allowedGroupIds: [groupId], allowedPrincipals: ["ubuntu", "ec2-user"], requireMfa: true, maxTtlSeconds: 300,
};
const rdpTarget = {
  ...sshTarget, slug: "rdp-host", name: "RDP host", protocol: "rdp", hostname: "rdp.example.test", port: 3389,
  allowedPrincipals: ["ACME\\operator"], bastionSecret: secret,
};

async function checkedJson<T>(response: Response, expectedStatus = 200): Promise<T> {
  const payload = await response.json() as T;
  expect({ status: response.status, error: (payload as { error?: string }).error }).toEqual({ status: expectedStatus, error: undefined });
  return payload;
}

async function setup() {
  const fixture = await startApp();
  const { env, sqlite, jar, adminId } = fixture;
  const cookie = () => [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
  const adminCookie = cookie();
  const { user } = await createAuth(env).api.createUser({ body: {
    email: userEmail, name: "PAM Operator", password: PASSWORD, role: "user", data: { username: "pamoperator", emailVerified: true },
  } });
  jar.clear();
  const login = await fixture.call("/api/auth/sign-in/username", { username: "pamoperator", password: PASSWORD });
  const { token } = await checkedJson<{ token: string }>(login);
  const operatorCookie = cookie();
  const now = new Date().toISOString();
  sqlite.query("INSERT INTO directory_groups (id, name, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
    .run(groupId, "PAM operators", adminId, now, now);

  function call(path: string, sessionCookie: string | null, method = "GET", body?: unknown, overrides?: Partial<Env>, origin = ORIGIN) {
    const headers = new Headers({ Origin: origin });
    if (sessionCookie) headers.set("Cookie", sessionCookie);
    if (body !== undefined) headers.set("Content-Type", "application/json");
    return router.fetch(new Request(new URL(path, ORIGIN), { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }),
      overrides ? { ...env, ...overrides } : env);
  }

  return {
    env, sqlite, user, token, operatorCookie,
    admin: (path: string, method?: string, body?: unknown, overrides?: Partial<Env>) => call(`/api/admin/pam${path}`, adminCookie, method, body, overrides),
    operator: (path: string, method?: string, body?: unknown, overrides?: Partial<Env>, origin?: string) => call(`/api/pam${path}`, operatorCookie, method, body, overrides, origin),
    member: () => sqlite.query("INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES (?, ?, ?, ?)")
      .run(groupId, user.id, adminId, now),
    proveMfa: () => recordSessionMfaProof(env, token, user.id, "totp"),
  };
}

async function generatePublicKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return jwkToOpenSshEcdsaPublicKey(jwk, "test key");
}

type Certificate = { certificate: string; serial: number; validAfter: number; validBefore: number; principals: string[]; caPublicKey: string };

test("issues an OpenSSH user certificate and verifies its complete wire format and CA signature", async () => {
  const app = await setup();
  const fallbackEnv = { AEAD_SEALING_KEY: undefined };
  expect((await app.operator("/targets")).status).toBe(200);
  expect((await router.request(new URL("/api/admin/pam/ca", ORIGIN), { headers: { Cookie: app.operatorCookie } }, app.env)).status).toBe(403);
  const ca = await checkedJson<{ opensshPublicKey: string }>(await app.admin("/ca", "GET", undefined, fallbackEnv));
  expect((app.sqlite.query("SELECT private_jwk_encrypted FROM pam_ssh_ca").get() as { private_jwk_encrypted: string }).private_jwk_encrypted).toStartWith("hkdf1.");
  expect((await app.admin("/targets", "POST", sshTarget)).status).toBe(201);
  app.member();
  expect(await app.proveMfa()).toBe(true);
  const publicKey = await generatePublicKey();
  const body = { targetSlug: sshTarget.slug, principals: sshTarget.allowedPrincipals, publicKey, ttlSeconds: 2400 };
  const result = await checkedJson<Certificate>(await app.operator("/ssh/certificates", "POST", body), 201);
  expect(result.certificate).toStartWith(`${openSshUserCertType} `);
  expect(result.caPublicKey).toBe(ca.opensshPublicKey);
  expect(result.validBefore - result.validAfter).toBe(300);
  const cert = await parseAndVerifyOpenSshUserCert(result.certificate, ca.opensshPublicKey);
  expect(cert.curve).toBe("nistp256");
  expect(cert.point).toEqual((await parseOpenSshEcdsaPublicKey(publicKey)).point);
  expect(cert.signatureKey).toEqual((await parseOpenSshEcdsaPublicKey(ca.opensshPublicKey)).blob);
  expect(cert.nonce).toHaveLength(32);
  expect(cert.type).toBe(1);
  expect(cert.serial).toBe(BigInt(result.serial));
  expect(cert.keyId).toStartWith(`workpass:${sshTarget.slug}:`);
  expect(cert.principals).toEqual(["ubuntu", "ec2-user"]);
  expect(cert.validAfter).toBe(BigInt(result.validAfter));
  expect(cert.validBefore).toBe(BigInt(result.validBefore));
  expect(cert.criticalOptions.size).toBe(0);
  expect([...cert.extensions]).toEqual([["permit-pty", new Uint8Array()]]);
  expect(cert.reserved).toHaveLength(0);

  if (Bun.which("ssh-keygen")) {
    const openssh = spawnSync("ssh-keygen", ["-Lf", "/dev/stdin"], { input: `${result.certificate}\n`, encoding: "utf8" });
    expect({ status: openssh.status, stderr: openssh.stderr }).toEqual({ status: 0, stderr: "" });
    expect(openssh.stdout).toContain(`Serial: ${result.serial}`);
  }
  const [type, blob] = result.certificate.split(" ");
  const wire = Uint8Array.from(atob(blob!), (character) => character.charCodeAt(0));
  wire[wire.length - 1] = wire[wire.length - 1]! ^ 1;
  const tampered = `${type} ${btoa(String.fromCharCode(...wire))}`;
  await expect(parseAndVerifyOpenSshUserCert(tampered, ca.opensshPublicKey)).rejects.toThrow("signature");
  const rotated = await checkedJson<{ opensshPublicKey: string }>(await app.admin("/ca/rotate", "POST"));
  expect(rotated.opensshPublicKey).not.toBe(ca.opensshPublicKey);
  await expect(parseAndVerifyOpenSshUserCert(result.certificate, rotated.opensshPublicKey)).rejects.toThrow("trusted CA");

  const rotatedCert = await checkedJson<Certificate>(await app.operator("/ssh/certificates", "POST", body), 201);
  expect((await parseAndVerifyOpenSshUserCert(rotatedCert.certificate, rotated.opensshPublicKey)).serial).toBe(BigInt(rotatedCert.serial));
  expect(app.sqlite.query("SELECT outcome FROM audit_events WHERE event_type = 'pam.ssh.certificate.issue'").all())
    .toEqual([{ outcome: "success" }, { outcome: "success" }]);
  app.sqlite.close();
});

test("rejects invalid SSH principals, missing session MFA, unentitled groups and origin or geo mismatch", async () => {
  const app = await setup();
  expect((await app.admin("/targets", "POST", sshTarget)).status).toBe(201);
  const publicKey = await generatePublicKey();
  const request = { targetSlug: sshTarget.slug, principals: ["ubuntu"], publicKey };
  expect(await checkedJson(await app.operator("/targets"))).toEqual({ targets: [] });
  expect((await app.operator("/ssh/certificates", "POST", request)).status).toBe(403);
  const unassigned = { ...sshTarget, slug: "unassigned-ssh", name: "Unassigned SSH", allowedGroupIds: [] };
  expect((await app.admin("/targets", "POST", unassigned)).status).toBe(201);
  expect(await checkedJson(await app.operator("/targets"))).toEqual({ targets: [] });
  app.member();
  const listed = await checkedJson<{ targets: Array<{ slug: string }> }>(await app.operator("/targets"));
  expect(listed.targets.map((target) => target.slug)).toEqual([sshTarget.slug]);
  expect((await app.operator("/ssh/certificates", "POST", request)).status).toBe(403);
  expect(await app.proveMfa()).toBe(true);
  expect((await app.operator("/ssh/certificates", "POST", { ...request, targetSlug: unassigned.slug })).status).toBe(403);
  expect((await app.operator("/ssh/certificates", "POST", { ...request, principals: ["ubuntu", "root"] })).status).toBe(403);
  expect((await app.operator("/ssh/certificates", "POST", { ...request, principals: [] })).status).toBe(403);
  expect((await app.operator("/ssh/certificates", "POST", request, undefined, "https://other.test")).status).toBe(403);

  const point = Uint8Array.of(4, ...new Uint8Array(64));
  const invalidBlob = writeBytes(writeString("ecdsa-sha2-nistp256"), writeString("nistp256"), writeString(point));
  const invalidPublicKey = `ecdsa-sha2-nistp256 ${btoa(String.fromCharCode(...invalidBlob))}`;
  expect((await app.operator("/ssh/certificates", "POST", { ...request, publicKey: invalidPublicKey })).status).toBe(400);
  expect([...encodeMpint(Uint8Array.of(0, 0, 128))]).toEqual([0, 0, 0, 2, 0, 128]);
  expect([...encodeMpint(Uint8Array.of(0, 0))]).toEqual([0, 0, 0, 0]);

  const binding = { SESSION_BINDING_MODE: "enforce", SESSION_BINDING_GEOIP: "country" } as const;
  const original = new Request(ORIGIN);
  Object.defineProperty(original, "cf", { value: { country: "KR" } });
  expect(await bindSessionNetwork({ env: { ...app.env, ...binding }, sessionToken: app.token, userId: app.user.id, request: original })).toBe(true);
  const approved = new Request(`${ORIGIN}/api/pam/ssh/certificates`, {
    method: "POST", headers: { Origin: ORIGIN, Cookie: app.operatorCookie }, body: JSON.stringify(request),
  });
  Object.defineProperty(approved, "cf", { value: { country: "KR" } });
  expect((await router.fetch(approved, { ...app.env, ...binding })).status).toBe(201);
  expect((await app.operator("/ssh/certificates", "POST", request, binding)).status).toBe(401);
  app.sqlite.close();
});

async function signBastionRequest(body: string, timestamp: string, signingSecret = secret) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(signingSecret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(`${timestamp}.${body}`));
  return Array.from(new Uint8Array(mac), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

test("authenticates bastion requests over the raw body and redeems each RDP ticket at most once", async () => {
  const app = await setup();
  const { target } = await checkedJson<{ target: { hasBastionSecret: boolean; bastionSecret?: string } }>(await app.admin("/targets", "POST", rdpTarget), 201);
  expect(target.hasBastionSecret).toBe(true);
  expect(target.bastionSecret).toBeUndefined();
  expect((await app.admin(`/targets/${rdpTarget.slug}`, "DELETE")).status).toBe(409);
  const input = { targetSlug: rdpTarget.slug, principal: rdpTarget.allowedPrincipals[0] };
  expect((await app.operator("/rdp/tickets", "POST", input)).status).toBe(403);
  app.member();
  expect((await app.operator("/rdp/tickets", "POST", input)).status).toBe(403);
  expect(await app.proveMfa()).toBe(true);
  expect((await app.operator("/rdp/tickets", "POST", { ...input, principal: "Administrator" })).status).toBe(403);

  async function issue() {
    const start = Date.now();
    const result = await checkedJson<{ ticket: string; expiresAt: string; rdpFileContent: string }>(await app.operator("/rdp/tickets", "POST", input), 201);
    expect(Date.parse(result.expiresAt)).toBeGreaterThanOrEqual(start + 120_000);
    expect(Date.parse(result.expiresAt)).toBeLessThanOrEqual(Date.now() + 120_000);
    expect(result.rdpFileContent).toBe(`full address:s:rdp.example.test:3389\nusername:s:ACME\\operator\ngatewayaccesstoken:s:${result.ticket}\n`);
    return result.ticket;
  }

  function verify(body: string, timestamp: string, signature: string) {
    return router.request(new URL("/api/pam/rdp/verify", ORIGIN), {
      method: "POST", body, headers: { "X-Bastion-Timestamp": timestamp, "X-Bastion-Signature": signature, "Content-Type": "application/json" },
    }, app.env);
  }

  async function signed(ticket: string, ageSeconds = 0) {
    const body = JSON.stringify({ ticket }, null, 2);
    const timestamp = String(Math.floor(Date.now() / 1000) - ageSeconds);
    const signature = await signBastionRequest(body, timestamp);
    return { body, timestamp, signature, redeem: () => verify(body, timestamp, signature) };
  }

  const ticket = await issue();
  const ready = await signed(ticket);
  expect((await verify(ready.body, ready.timestamp, "00".repeat(32))).status).toBe(401);
  expect((await verify(JSON.stringify({ ticket }), ready.timestamp, ready.signature)).status).toBe(401);
  expect((await (await signed(ticket, 121)).redeem()).status).toBe(401);
  const redeemed = await Promise.all([ready.redeem(), ready.redeem()]);
  expect(redeemed.map((response) => response.status).sort()).toEqual([200, 401]);
  expect(await redeemed.find((response) => response.ok)?.json()).toEqual({
    allowed: true, userId: app.user.id, email: userEmail, hostname: rdpTarget.hostname, port: rdpTarget.port, principal: input.principal,
  });
  expect((await ready.redeem()).status).toBe(401);

  const revoked = await signed(await issue());
  const { grants } = await checkedJson<{ grants: Array<{ id: string; consumedAt: string | null }> }>(await app.admin("/grants"));
  expect(grants).toHaveLength(2);
  const unconsumed = grants.find((grant) => grant.consumedAt === null)!;
  expect((await app.admin(`/grants/${unconsumed.id}/revoke`, "POST")).status).toBe(200);
  expect((await revoked.redeem()).status).toBe(401);

  const disabled = await signed(await issue());
  expect((await app.admin(`/targets/${rdpTarget.slug}/disable`, "POST")).status).toBe(200);
  expect((await app.admin(`/targets/${rdpTarget.slug}/enable`, "POST")).status).toBe(200);
  expect((await disabled.redeem()).status).toBe(401);

  const deactivated = await signed(await issue());
  app.sqlite.query('UPDATE "user" SET banned = 1 WHERE id = ?').run(app.user.id);
  expect((await deactivated.redeem()).status).toBe(401);
  expect((await app.operator("/targets")).status).toBe(401);
  expect(app.sqlite.query("SELECT COUNT(*) AS count FROM audit_events WHERE event_type = 'pam.rdp.ticket.redeem' AND outcome = 'success'").get()).toEqual({ count: 1 });
  await cleanupPamState(app.env, new Date(Date.now() + 121_000));
  expect(app.sqlite.query("SELECT COUNT(*) AS count FROM pam_issued_grants").get()).toEqual({ count: 0 });
  app.sqlite.close();
});
