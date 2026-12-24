import { expect, test } from "bun:test";
import { recordAdaptiveMfaExemption } from "../../src/security/pre-auth-network-gate";
import { harness } from "./hardening-harness";

test("the exemptions' source is added to an older table, once, and older rows stay", async () => {
  const h = harness();
  await h.setup();
  const migrate = () => h.admin.call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${h.env.MIGRATION_TOKEN}` } });
  const columns = async () => (await h.db.prepare("PRAGMA table_info(session_adaptive_mfa_exemptions)").all<{ name: string }>()).results.map(({ name }) => name);
  const names = ["session_token", "user_id", "reason", "created_at", "expires_at", "source_id"];
  expect(await columns()).toEqual(names);
  await h.db.prepare("DROP TABLE session_adaptive_mfa_exemptions").run();
  await h.db.prepare(`CREATE TABLE session_adaptive_mfa_exemptions (session_token TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('corporate_network', 'trusted_device')), created_at TEXT NOT NULL, expires_at TEXT NOT NULL)`).run();
  await h.db.prepare("INSERT INTO session_adaptive_mfa_exemptions VALUES ('old', 'u', 'trusted_device', 'x', '2099-01-01')").run();
  for (let i = 0; i < 2; i++) {
    expect((await migrate()).status).toBe(200);
    expect(await columns()).toEqual(names);
  }
  expect(await h.db.prepare("SELECT source_id FROM session_adaptive_mfa_exemptions WHERE session_token = 'old'").first()).toEqual({ source_id: null });
  expect(await recordAdaptiveMfaExemption(h.env, "new", "u", { reason: "trusted_device", sourceId: "d" })).toBeTrue();
});
