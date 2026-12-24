import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { parseRolloutConfig } from "../scripts/rollout/config";
import { needed } from "../scripts/rollout/secrets";
import worker from "../src/index";
import type { Env } from "../src/env";
import { createTestD1 } from "./test-d1";

/** The variables production gets, with invented values for just the secrets they call for. */
const { vars, origin } = parseRolloutConfig(readFileSync("wrangler.jsonc", "utf8"));
const key = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const secrets = Object.fromEntries(needed(vars).map((name) => [name, /MASTER_KEY|SEALING_KEY/.test(name) ? key : `${name.toLowerCase()}-0123456789abcdef-0123456789`]));

describe("the configuration production is deployed with", () => {
  const { db } = createTestD1();
  const env = { DB: db, ...vars, ...secrets } as unknown as Env;
  const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
  const call = (path: string, init?: RequestInit, on: Env = env) => worker.fetch(new Request(`${origin}${path}`, init), on, ctx);

  beforeAll(async () => {
    const token = "migration-token-0123456789abcdef-0123456789";
    const window = { ...env, ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: token } as Env;
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${token}` } }, window)).status).toBe(200);
  });

  test("starts, and announces the grants that are switched on", async () => {
    const response = await call("/.well-known/openid-configuration");
    expect(response.status).toBe(200);
    const { grant_types_supported: grants } = await response.json() as { grant_types_supported: string[] };
    expect(grants).toEqual(expect.arrayContaining([
      "urn:ietf:params:oauth:grant-type:device_code", "urn:openid:params:grant-type:ciba", "urn:ietf:params:oauth:grant-type:token-exchange",
    ]));
    expect((await call("/api/config/login")).status).toBe(200);
  });

  test("keeps its one-time and development doors shut", async () => {
    expect((await call("/_internal/migrate", { method: "POST" })).status).toBe(404);
    expect((await call("/api/admin/bootstrap", { method: "POST", headers: { Origin: origin } })).status).toBe(404);
    for (const name of ["ALLOW_PLAINTEXT_PASSWORD_LOGIN", "LOCATION_PROOF_ALLOW_LEGACY_JSON", "ENABLE_DEV_MOCKS", "SCIM_DEV_LOOPBACK_TARGET", "FINGERPRINT_BREAK_GLASS"]) expect(vars).not.toHaveProperty(name);
    expect(vars.DBSC_REQUIRED).toBe("false");
  });

  test("takes no request at the integrations without their token", async () => {
    const json = { "Content-Type": "application/json" };
    expect((await call("/scim/v2/Users")).status).toBe(401);
    expect((await call("/api/auth/oauth2/register", { method: "POST", headers: json, body: JSON.stringify({ redirect_uris: ["https://a.example/cb"] }) })).status).toBe(401);
    expect((await call("/api/oauth1/consumers", { method: "POST", headers: json, body: "{}" })).status).toBe(401);
  });
});
