/**
 * Expression sandbox isolation (docs/design/authentik-policies.md): writes
 * stay inside the evaluation, growth is capped, regex helpers refuse
 * catastrophic patterns, ak_send_email refuses header injection, and
 * ak_create_event cannot make a notification rule feed itself. Runs with
 * `bun test tests/policies/expression-sandbox.test.ts`.
 */

import { describe, expect, test } from "bun:test";
import { insertAuditEvent } from "../../src/audit/store";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import { evaluateExpression, MAX_STRING_LENGTH } from "../../src/policies/expression";
import { buildGlobals, catastrophicRegexReason } from "../../src/policies/helpers";
import { createTestD1 } from "../test-d1";

const evalWith = async (source: string, globals: Record<string, unknown> = {}, budget = 100_000) =>
  (await evaluateExpression(source, () => ({ ...globals }), budget)).value;

const HELPER_ENV = {
  AUTH_BASE_URL: "https://idp.test",
  DB: {
    prepare: () => ({
      bind: () => ({ first: async () => null, all: async () => ({ results: [] }) }),
    }),
  },
} as unknown as Env;

const SNAPSHOT = { id: "u1", email: "jane@example.test", name: "Jane", username: "jane", attributes: { tier: "basic" }, roles: ["member"] };

const evalHelpers = async (source: string, context: Record<string, unknown> = {}, env: Env = HELPER_ENV) => {
  const messages: string[] = [];
  const result = await evaluateExpression(
    source,
    () => buildGlobals(
      { messages, callPolicyByName: async () => ({ passing: false, messages: [], rawResult: null }) },
      env,
      { user: SNAPSHOT, clientIp: null, subject: null, context, requestPath: "/policies/test" } as never,
    ),
    100_000,
  );
  return { value: result.value, messages };
};

describe("writes cannot leave the evaluation", () => {
  test("host namespaces are read-only and stay intact for later evaluations", async () => {
    await expect(evalHelpers("JSON.parse = 1; return true")).rejects.toThrow("assignment is limited");
    await expect(evalHelpers("Date.now = 1; return true")).rejects.toThrow("assignment is limited");
    await expect(evalHelpers('Math["PI"] = 3; return true')).rejects.toThrow("assignment is limited");
    await expect(evalHelpers("JSON = 1; return true")).rejects.toThrow("read-only");
    await expect(evalHelpers("regex_match = 1; return true")).rejects.toThrow("read-only");
    await expect(evalHelpers("request = {}; return true")).rejects.toThrow("read-only");
    await expect(evalHelpers("ak_logger.info = 1; return true")).rejects.toThrow("assignment is limited");
    expect(typeof JSON.parse).toBe("function");
    expect(typeof Date.now).toBe("function");
    // A later evaluation still sees working helpers.
    expect((await evalHelpers('return regex_match("admin", "^adm")')).value).toBe(true);
  });

  test("namespaces are fresh per evaluation, not the host objects", async () => {
    let seen: unknown;
    await evaluateExpression("return true", (state) => {
      void state;
      const globals = buildGlobals({ messages: [], callPolicyByName: async () => ({ passing: true, messages: [] }) }, HELPER_ENV,
        { user: null, clientIp: null, subject: null, context: {} } as never);
      seen = globals.JSON;
      return globals;
    });
    expect(seen).not.toBe(JSON);
    expect(Object.isFrozen(seen)).toBe(true);
  });

  test("the user snapshot and caller data cannot be changed", async () => {
    await expect(evalHelpers('request.user.email = "evil@example.test"; return true')).rejects.toThrow("assignment is limited");
    await expect(evalHelpers('request.user.roles.push("admin"); return true')).rejects.toThrow("assignment is limited");
    await expect(evalHelpers('request.user.roles[0] = "admin"; return true')).rejects.toThrow("assignment is limited");
    await expect(evalHelpers('request.user.attributes.tier = "gold"; return true')).rejects.toThrow("assignment is limited");
    // Parking host state inside the context does not make it writable.
    await expect(evalHelpers('context.u = request.user; context.u.roles.push("admin"); return true')).rejects.toThrow("assignment is limited");
    expect(SNAPSHOT.roles).toEqual(["member"]);
    expect(SNAPSHOT.attributes).toEqual({ tier: "basic" });
    const data = { user: { roles: ["admin"] } };
    await expect(evalWith('data.user.flag = true; return true', { data })).rejects.toThrow("assignment is limited");
    expect(data.user).toEqual({ roles: ["admin"] });
  });

  test("a later policy in the same request cannot reach the snapshot through the context", async () => {
    const shared: Record<string, unknown> = {};
    await evalHelpers("context.u = request.user; return true", shared);
    await expect(evalHelpers('context.u.roles.push("admin"); return true', shared)).rejects.toThrow("assignment is limited");
    expect(SNAPSHOT.roles).toEqual(["member"]);
  });

  test("locals, own literals and the request context stay writable", async () => {
    expect(await evalWith(`
      let o = { a: 1 };
      o.a = 2;
      let list = [];
      list.push(1);
      list[1] = 2;
      let parts = "a,b".split(",");
      parts.push("c");
      return o.a + list.length + parts.length
    `)).toBe(7);
    const ctx: Record<string, unknown> = { prompt_data: { username: "old", email: "x@y.test" } };
    expect((await evalHelpers('prompt_data.username = "new"; context.flag = true; context.list = []; context.list.push(1); return true', ctx)).value).toBe(true);
    expect(ctx).toEqual({ prompt_data: { username: "new", email: "x@y.test" }, flag: true, list: [1] });
  });

  test("object literals cannot set blocked keys", async () => {
    await expect(evalWith('let o = { "__proto__": { polluted: true } }; return true')).rejects.toThrow("not permitted");
  });
});

describe("growth is capped", () => {
  test("repeat, padStart, padEnd and concatenation stop at the string cap", async () => {
    await expect(evalWith('return "x".repeat(1000000)')).rejects.toThrow("longer than");
    await expect(evalWith('return "".padStart(10000000, "ab")')).rejects.toThrow("longer than");
    await expect(evalWith('return "".padEnd(10000000)')).rejects.toThrow("longer than");
    await expect(evalWith('let s = "x"; while (true) { s = s + s } return s')).rejects.toThrow("longer than");
    await expect(evalWith('let s = "x"; while (true) { s = s.concat(s) } return s')).rejects.toThrow("longer than");
    await expect(evalWith('let s = "x"; while (true) { s += s } return s')).rejects.toThrow("longer than");
    await expect(evalWith('let s = "ab"; return s.replace("a", "$&$&$&$&$&$&$&$&".repeat(4000))')).rejects.toThrow("longer than");
    expect(await evalWith('return "ab".repeat(3)')).toBe("ababab");
    expect(String(await evalWith(`return "x".repeat(${MAX_STRING_LENGTH})`)).length).toBe(MAX_STRING_LENGTH);
  });

  test("nested arrays cannot expand through join, + or loose equality", async () => {
    const nest = 'let a = ["xxxxxxxx", "xxxxxxxx"]; let i = 0; while (i < 30) { a = [a, a]; i = i + 1 }';
    await expect(evalWith(`${nest}; return a.join("")`)).rejects.toThrow("longer than");
    await expect(evalWith(`${nest}; return "" + a`)).rejects.toThrow("longer than");
    await expect(evalWith(`${nest}; return a == "x"`)).rejects.toThrow("longer than");
    await expect(evalWith(`${nest}; let o = {}; return o[a]`)).rejects.toThrow("longer than");
    expect(await evalWith('return ["a", ["b", "c"]].join("-")')).toBe("a-b,c");
    expect(await evalWith('return [1, 2] == "1,2"')).toBe(true);
  });

  test("arrays stop at the element cap", async () => {
    await expect(evalWith("let a = [1]; while (true) { a = a.concat(a) } return a")).rejects.toThrow("array longer than");
    await expect(evalHelpers("return Array(4294967295)")).rejects.toThrow("array longer than");
    await expect(evalHelpers("let a = Array(4294967295); return a.join(\"\")")).rejects.toThrow("array longer than");
  });
});

describe("regex helpers bound their work", () => {
  test("catastrophic patterns are refused before they run", async () => {
    for (const pattern of ["(a+)+$", "(.*)*x", "(a|a)*b", "((ab)*)+", "(\\\\d+){2,}", "(a)\\\\1"]) {
      await expect(evalHelpers(`return regex_match("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", "${pattern}")`)).rejects.toThrow("regex_match");
    }
    await expect(evalHelpers('return regex_replace("aaaa", "(a+)+", "")')).rejects.toThrow("regex_replace");
    expect(catastrophicRegexReason("(a+)+")).not.toBeNull();
    expect(catastrophicRegexReason("[(a+)+]")).toBeNull();
  });

  test("pattern, input and replacement lengths are bounded", async () => {
    await expect(evalHelpers(`return regex_match("a", "${"a".repeat(600)}")`)).rejects.toThrow("limited to 512");
    await expect(evalHelpers('return regex_match("a".repeat(5000), "a")')).rejects.toThrow("limited to 4096");
    await expect(evalHelpers('return regex_replace("a", "a", "b".repeat(2000))')).rejects.toThrow("limited to 1024");
  });

  test("ordinary patterns keep working", async () => {
    expect((await evalHelpers('return regex_match("not-admin-jane", ".*admin.*")')).value).toBe(true);
    expect((await evalHelpers('return regex_match("root", "^(admin|root)$")')).value).toBe(true);
    expect((await evalHelpers('return regex_match("ab12", "^[a-z]+\\\\d{2}$")')).value).toBe(true);
    expect((await evalHelpers('return regex_replace("jane@corp.test", "(.+)@.+", "$1")')).value).toBe("jane");
  });
});

describe("ak_send_email refuses header injection", () => {
  test("recipients must be single plain addresses", async () => {
    const bad = [
      '"a@example.test, b@example.test"',
      '"a@example.test\r\nBcc: c@example.test"',
      '"<a@example.test>"',
      '"Jane <a@example.test>"',
      '"a@example.test\n"',
    ];
    for (const address of bad) {
      await expect(evalHelpers(`return ak_send_email(${address}, "Hi", { body: "x" })`)).rejects.toThrow("one address or a list");
    }
  });

  test("subjects may not carry line breaks", async () => {
    await expect(evalHelpers('return ak_send_email("a@example.test", "Hi\r\nBcc: c@example.test", { body: "x" })')).rejects.toThrow("line breaks");
  });

  test("a valid message gets past validation to delivery", async () => {
    // No provider in this environment: the failure is the delivery layer's.
    await expect(evalHelpers('return ak_send_email("a@example.test", "Hi", { body: "x" })')).rejects.toThrow("not configured");
  });
});

describe("ak_create_event cannot recurse through notification rules", () => {
  test("an event a rule's policy creates is recorded once and does not evaluate rules again", async () => {
    const db = createTestD1().db;
    const env = { DB: db, AUTH_BASE_URL: "https://idp.test" } as never;
    await ensureApplicationTables({ DB: db } as never);
    const ruleId = crypto.randomUUID();
    await db.prepare(
      `INSERT INTO notification_rules (id, name, transports, enabled, created_by, created_at)
       VALUES (?, 'echo', ?, 1, 'admin', '2026-01-01T00:00:00Z')`,
    ).bind(ruleId, JSON.stringify([{ kind: "webhook", url: "https://hooks.example.test/events" }])).run();
    const policyId = crypto.randomUUID();
    await db.prepare(
      `INSERT INTO policies (id, name, type, config, enabled, execution_logging, created_by, created_at)
       VALUES (?, 'echo-every-event', 'expression', ?, 1, 0, 'admin', '2026-01-01T00:00:00Z')`,
    ).bind(policyId, JSON.stringify({ expression: 'ak_create_event("policy.echo"); return true' })).run();
    await db.prepare(
      `INSERT INTO policy_bindings (id, target, target_ref, policy_id, order_index, mode, negate,
         failure_result, enabled, created_by, created_at)
       VALUES (?, 'notification_rule', ?, ?, 0, 'all', 0, 'fail', 1, 'admin', '2026-01-01T00:00:00Z')`,
    ).bind(crypto.randomUUID(), ruleId, policyId).run();

    await insertAuditEvent(env, {
      id: crypto.randomUUID(), actor_user_id: null, target_user_id: null,
      event_type: "authentication.opaque.login", outcome: "success", request_path: "/api/opaque/auth/finish",
    });

    const echoes = await db.prepare("SELECT event_context FROM audit_events WHERE event_type = 'policy.echo'").all<{ event_context: string }>();
    expect(echoes.results.length).toBe(1);
    expect(JSON.parse(echoes.results[0]!.event_context)).toEqual({ notification_depth: 1, origin: { kind: "system" } });
    const queued = await db.prepare("SELECT COUNT(*) AS count FROM pending_event_notifications").first<{ count: number }>();
    expect(queued?.count).toBe(1);
  });

  test("outside a notification rule the created event is an ordinary one", async () => {
    let bound: unknown[] = [];
    const env = {
      AUTH_BASE_URL: "https://idp.test",
      DB: {
        prepare: (sql: string) => ({
          bind: (...values: unknown[]) => {
            if (sql.includes("INSERT INTO audit_events")) bound = values;
            return { first: async () => null, all: async () => ({ results: [] }), run: async () => ({ meta: { changes: 1 } }) };
          },
          all: async () => ({ results: [] }),
        }),
      },
    } as unknown as Env;
    expect((await evalHelpers('return ak_create_event("policy.login.note")', {}, env)).value).toBe(true);
    expect(bound).toContain("policy.login.note");
    expect(bound.some((value) => typeof value === "string" && value.includes("notification_depth"))).toBe(false);
  });
});
