import { beforeAll, describe, expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { dispatchSSFEvent, ensureSsfDispatchTables, upsertSsfRecipient } from "../../src/ssf/dispatch";
import { createTestD1 } from "../test-d1";

/**
 * SSF recipient registration: the delivery token is a credential for the
 * recipient and is stored sealed (legacy plaintext rows keep working), and
 * the endpoint is validated when it is registered, not only when used.
 */

const ORIGIN = "http://127.0.0.1:8787";
const MGMT_TOKEN = "ssf-management-token-0123456789abcdef";
const EVENT = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

describe("SSF recipient storage", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "ssf-sealing-secret-0123456789abcdef-0123", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_SSF_SENDER: "true", SSF_MANAGEMENT_TOKEN: MGMT_TOKEN,
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(3))),
  } as unknown as Env;
  const run = (request: Request) => worker.fetch(request, env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
  const register = (body: Record<string, unknown>) => run(new Request(`${ORIGIN}/api/ssf/streams`, {
    method: "POST", headers: { Authorization: `Bearer ${MGMT_TOKEN}`, "Content-Type": "application/json" }, body: JSON.stringify(body),
  }));
  async function deliveredAuthorization(recipientId: string): Promise<string | null> {
    let seen: string | null = null;
    const send = (async (_url: unknown, init?: RequestInit) => {
      seen = new Headers(init?.headers).get("Authorization");
      return new Response(null, { status: 202 });
    }) as unknown as typeof fetch;
    const result = await dispatchSSFEvent(env, { recipientId, eventType: EVENT, subject: { format: "email", email: "u@example.test" } }, send);
    expect(result.state).toBe("delivered");
    return seen;
  }

  beforeAll(async () => {
    expect((await run(new Request(`${ORIGIN}/_internal/migrate`, { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } }))).status).toBe(200);
    await ensureSsfDispatchTables(env.DB);
  });

  test("the delivery token is sealed at rest and still sent to the recipient", async () => {
    expect((await register({ id: "sealed", audience: "sealed", endpoint: "https://receiver.test/events", event_types: [EVENT], delivery_token: "shared-secret-0123456789" })).status).toBe(201);
    const row = await db.prepare("SELECT delivery_token FROM ssf_recipients WHERE id = 'sealed'").first<{ delivery_token: string }>();
    expect(row!.delivery_token).not.toContain("shared-secret");
    expect(await deliveredAuthorization("sealed")).toBe("Bearer shared-secret-0123456789");
  });

  test("a token sealed for another recipient id is not accepted for this one", async () => {
    const sealed = (await db.prepare("SELECT delivery_token FROM ssf_recipients WHERE id = 'sealed'").first<{ delivery_token: string }>())!.delivery_token;
    await upsertSsfRecipient(env, { id: "copy", audience: "copy", endpoint: "https://receiver.test/events", eventTypes: [EVENT] });
    await db.prepare("UPDATE ssf_recipients SET delivery_token = ? WHERE id = 'copy'").bind(sealed).run();
    await expect(dispatchSSFEvent(env, { recipientId: "copy", eventType: EVENT, subject: { format: "email" } })).rejects.toThrow("Recipient not found");
  });

  test("legacy plaintext rows keep working", async () => {
    await upsertSsfRecipient(env, { id: "legacy", audience: "legacy", endpoint: "https://receiver.test/events", eventTypes: [EVENT] });
    await db.prepare("UPDATE ssf_recipients SET delivery_token = 'legacy-plain-token' WHERE id = 'legacy'").run();
    expect(await deliveredAuthorization("legacy")).toBe("Bearer legacy-plain-token");
  });

  test("the endpoint is validated at registration", async () => {
    for (const endpoint of ["http://receiver.test/events", "https://user:pass@receiver.test/e", "https://receiver.test/e#frag", "not a url"]) {
      expect((await register({ id: "bad", audience: "bad", endpoint, event_types: [EVENT] })).status).toBe(400);
    }
    await expect(upsertSsfRecipient(env, { id: "bad", audience: "bad", endpoint: "http://receiver.test/e", eventTypes: [EVENT] })).rejects.toThrow("Recipient endpoint");
    const stored = await db.prepare("SELECT COUNT(*) AS n FROM ssf_recipients WHERE id = 'bad'").first<{ n: number }>();
    expect(stored!.n).toBe(0);
  });

  test("a delivery token is refused without sealed storage", async () => {
    const key = env.AEAD_SEALING_KEY;
    env.AEAD_SEALING_KEY = undefined;
    try {
      expect((await register({ id: "nokey", audience: "nokey", endpoint: "https://receiver.test/events", event_types: [EVENT], delivery_token: "plain" })).status).toBe(503);
    } finally { env.AEAD_SEALING_KEY = key; }
  });
});
