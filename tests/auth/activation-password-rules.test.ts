import { expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { ensureApplicationTables } from "../../src/db/schema";
import { activeAndBoundPasswordRules } from "../../src/security/account-activation";
import { createTestD1 } from "../test-d1";

/**
 * The activation screen enforces the strength rule in the browser too, so the
 * server must deliver it: off by default, and the strictest score among the
 * bound policies that turn it on.
 */

test("password rules carry checkStrength and the strictest minScore", async () => {
  const { db } = createTestD1();
  const env = { DB: db } as unknown as Env;
  await ensureApplicationTables(env);
  expect(await activeAndBoundPasswordRules(env)).toMatchObject({ checkStrength: false, minScore: 0 });

  const now = new Date().toISOString();
  const policies: Array<[string, Record<string, unknown>]> = [
    ["weak-off", { checkStrength: false, minScore: 4 }],
    ["strength-2", { checkStrength: true, minScore: 2 }],
    ["strength-3", { checkStrength: true, minScore: 3 }],
  ];
  for (const [id, config] of policies) {
    await db.prepare("INSERT INTO policies (id, name, type, config, enabled, created_by, created_at) VALUES (?, ?, 'password', ?, 1, 'admin', ?)")
      .bind(id, id, JSON.stringify(config), now).run();
    await db.prepare("INSERT INTO policy_bindings (id, target, target_ref, policy_id, enabled, created_by, created_at) VALUES (?, 'password_entry', '', ?, 1, 'admin', ?)")
      .bind(`b-${id}`, id, now).run();
  }
  // A policy with the check off does not raise the score.
  expect(await activeAndBoundPasswordRules(env)).toMatchObject({ checkStrength: true, minScore: 3 });
});
