import { beforeEach, describe, expect, test } from "bun:test";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import { hashSessionToken } from "../../src/users/login-history";
import { deviceName, networkLabel, sessionVisitorDigest } from "../../src/users/where";
import { createTestD1 } from "../test-d1";

test("an address names its network with what is known of it", () => {
  const ip = "203.0.113.24";
  expect(networkLabel(ip, 4766, "Korea Telecom")).toBe("203.0.113.24 (AS4766, Korea Telecom)");
  expect(networkLabel(ip, "4766", " Korea Telecom ")).toBe("203.0.113.24 (AS4766, Korea Telecom)");
  expect(networkLabel(ip, "AS4766", null)).toBe("203.0.113.24 (AS4766)");
  expect(networkLabel(ip, undefined, "Korea Telecom")).toBe("203.0.113.24 (Korea Telecom)");
  expect(networkLabel(ip, "none", "\n ")).toBe(ip);
  expect(networkLabel(null, 4766, "Korea Telecom")).toBeNull();
  expect(networkLabel(ip, 1, "Evil\r\n기기: 내 노트북")).toBe("203.0.113.24 (AS1, Evil기기: 내 노트북)");
  expect(networkLabel(ip, null, "가".repeat(80))).toBe(`203.0.113.24 (${"가".repeat(60)})`);
});

describe("devices", () => {
  let env: Env;
  let sqlite: ReturnType<typeof createTestD1>["sqlite"];
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
  const device = (userId: string, digest: string, label: string, expiresAt = ago(-60_000), revokedAt: string | null = null) =>
    sqlite.query("INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, 'x', 'x', ?, ?)")
      .run(crypto.randomUUID(), userId, digest, label, expiresAt, revokedAt);

  beforeEach(async () => {
    const created = createTestD1();
    sqlite = created.sqlite;
    env = { DB: created.db } as unknown as Env;
    await ensureApplicationTables(env);
  });

  test("only the owner's own registered device goes by its name", async () => {
    device("u1", "mine", "회사 노트북");
    device("u2", "theirs", "남의 노트북");
    device("u1", "expired", "만료", ago(1_000));
    device("u1", "just-revoked", "방금 해제", ago(-60_000), ago(5_000));
    device("u1", "revoked", "해제", ago(-60_000), ago(120_000));
    const name = (digest: string | null | undefined, rough = "Mac OS X Chrome") => deviceName(env, "u1", digest, rough);
    expect(await name("mine")).toBe("등록된 기기 · 회사 노트북");
    expect(await name("just-revoked")).toBe("등록된 기기 · 방금 해제");
    for (const digest of ["theirs", "expired", "revoked", "never-seen"]) expect(await name(digest)).toBe("등록되지 않은 기기 · macOS Chrome");
    expect(await name("never-seen", "")).toBe("등록되지 않은 기기");
    for (const digest of [null, undefined, ""]) expect(await name(digest)).toBe("macOS Chrome");
    sqlite.exec("DROP TABLE trusted_devices");
    expect(await name("mine")).toBe("macOS Chrome");
  });

  test("a session leads to its browser by the binding, else by the sign-in, and only for its own user", async () => {
    const bind = (token: string, userId: string, digest: string | null) =>
      sqlite.query("INSERT INTO session_network_bindings (session_token, user_id, visitor_digest, network_level, geoip_level, bound_at) VALUES (?, ?, ?, 'off', 'off', 'x')").run(token, userId, digest);
    const login = async (token: string, userId: string, digest: string | null, at: string) =>
      sqlite.query("INSERT INTO login_history (id, user_id, occurred_at, session_token_hash, visitor_digest) VALUES (?, ?, ?, ?, ?)").run(crypto.randomUUID(), userId, at, await hashSessionToken(token), digest);
    bind("bound", "u1", "from-binding");
    bind("half-bound", "u1", null);
    bind("other-bound", "u2", "other");
    await login("half-bound", "u1", "older", ago(9_000));
    await login("half-bound", "u1", "newest", ago(5_000));
    await login("half-bound", "u1", null, ago(1_000));
    await login("other", "u2", "other", ago(1_000));
    expect(await sessionVisitorDigest(env, "u1", "bound")).toBe("from-binding");
    expect(await sessionVisitorDigest(env, "u1", "half-bound")).toBe("newest");
    for (const token of ["other", "other-bound", "unknown", "", null, undefined]) expect(await sessionVisitorDigest(env, "u1", token)).toBeNull();
    sqlite.exec("DROP TABLE session_network_bindings");
    expect(await sessionVisitorDigest(env, "u1", "half-bound")).toBe("newest");
    sqlite.exec("DROP TABLE login_history");
    expect(await sessionVisitorDigest(env, "u1", "half-bound")).toBeNull();
  });
});
