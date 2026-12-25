/** Shared setup for the second-factor / self-service hardening regressions. */
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

export const ORIGIN = "http://127.0.0.1:8787";
export const PASSWORD = "Harden-7d9Kpw9zL2xQ";

export function base32Decode(value: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, acc = 0;
  const out: number[] = [];
  for (const char of value.toUpperCase().replace(/=+$/, "")) {
    acc = (acc << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) { out.push((acc >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

export async function hotp(secret: Uint8Array, counter: number): Promise<string> {
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  const offset = mac[19]! & 0xf;
  const code = ((mac[offset]! & 0x7f) << 24) | (mac[offset + 1]! << 16) | (mac[offset + 2]! << 8) | mac[offset + 3]!;
  return String(code % 1_000_000).padStart(6, "0");
}

/** The server takes an authenticator code once in its 90 seconds; a test that needs the same one again forgets it here. */
export const forgetUsedCodes = (db: D1Database) => db.prepare("DELETE FROM app_opening_totp_uses").run();
export const totpNow = (secret: string) => hotp(base32Decode(secret), Math.floor(Date.now() / 30000));

type CallInit = { method?: string; body?: unknown; headers?: Record<string, string>; origin?: string | null };

export function harness(extra: Record<string, string> = {}) {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "harden-secret-0123456789abcdef-0123456789ab", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    ...extra,
  } as unknown as Env;

  /** One browser: its own cookie jar. */
  function browser() {
    const jar = new Map<string, string>();
    async function call(path: string, init: CallInit = {}) {
      const headers: Record<string, string> = { ...(init.headers ?? {}) };
      if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
      const method = init.method ?? "GET";
      if (method !== "GET" && init.origin !== null) headers.Origin = init.origin ?? ORIGIN;
      if (init.body !== undefined) headers["Content-Type"] = "application/json";
      const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
        method, headers, redirect: "manual",
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
      }), env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
      for (const cookie of response.headers.getSetCookie()) {
        const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
        if (i <= 0) continue;
        const value = pair.slice(i + 1);
        if (value === "") jar.delete(pair.slice(0, i)); else jar.set(pair.slice(0, i), value);
      }
      return response;
    }
    /** The raw session token behind the signed cookie. */
    const token = () => decodeURIComponent([...jar].find(([k]) => k.includes("session_token"))![1]).split(".")[0]!;
    async function signIn(username: string, password = PASSWORD) {
      jar.clear();
      return call("/api/auth/sign-in/username", { method: "POST", body: { username, password } });
    }
    return { jar, call, token, signIn };
  }

  const admin = browser();
  let adminId = "";

  async function setup(username = "hardenadmin") {
    await admin.call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } });
    const created = await admin.call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: `${username}@harden.test`, name: "Admin", username, password: PASSWORD },
    });
    adminId = ((await created.json()) as { user: { id: string } }).user.id;
    const signed = await admin.signIn(username);
    if (signed.status !== 200) throw new Error(`sign-in failed: ${signed.status}`);
    return adminId;
  }

  /** Test-only: an OPAQUE-registered account keeps no server-side password. */
  const dropCredentialPasswords = () => db.prepare("UPDATE account SET password = NULL WHERE providerId = 'credential'").run();

  /** Test-only: this session just re-proved its password (the OPAQUE gate exchange). */
  const passwordProof = (token: string, userId: string) => db.prepare(
    `INSERT INTO mfa_enroll_gates (session_token, user_id, password_at) VALUES (?, ?, ?)
     ON CONFLICT (session_token) DO UPDATE SET user_id = excluded.user_id, password_at = excluded.password_at`,
  ).bind(token, userId, Date.now()).run();

  return { db, env, browser, admin, setup, dropCredentialPasswords, passwordProof, adminId: () => adminId };
}
