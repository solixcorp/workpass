/**
 * Rollback safety of the CIBA approval columns (number_options,
 * approved_device_id, and verification_number before them): the previous
 * release (commit 14f74b3, extracted with git archive like
 * tests/auth/sign-in-names/rule6-rollback.test.ts) migrates, issues, lists,
 * decides and redeems on the schema the new release made, and the new release
 * keeps working afterwards without letting a row written there be approved.
 */
import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { startApp, ORIGIN } from "../oidc/oidc-harness";
import { sha256Hex } from "../../src/oauth/ciba";
import { addApprovalDevice, PHONE } from "./ciba-device";

const PREVIOUS_RELEASE = "14f74b3f24ee1ce4a2c75ec117fbd19008b41447";
const checkout = resolve(import.meta.dir, "../..");
const release = join(tmpdir(), `workpass-release-${PREVIOUS_RELEASE.slice(0, 12)}`);
if (!existsSync(join(release, "src/index.ts"))) {
  rmSync(release, { recursive: true, force: true });
  mkdirSync(release, { recursive: true });
  try {
    execFileSync("sh", ["-c", 'git -C "$1" archive "$2" src package.json | tar -x -C "$3"', "sh", checkout, PREVIOUS_RELEASE, release], { stdio: "pipe" });
  } catch (error) {
    rmSync(release, { recursive: true, force: true });
    throw new Error(`The previous release ${PREVIOUS_RELEASE} is not in this checkout (a shallow clone?): ${(error as Error).message}`);
  }
}
if (!existsSync(join(release, "node_modules"))) symlinkSync(join(checkout, "node_modules"), join(release, "node_modules"));
const previous = (await import(join(release, "src/index.ts"))).default as { fetch(request: Request, env: unknown, context: unknown): Promise<Response> };

const app = await startApp({ ENABLE_CIBA: "true" });
const client = await app.makeApp("payroll", "https://payroll.example.com/callback", { applicationType: "web", grants: ["authorization_code", "ciba"] }, "Payroll");
expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
const phone = await addApprovalDevice(app.env, app.adminId);
const basic = `Basic ${btoa(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(client.clientSecret!)}`)}`;
const context = { waitUntil: () => {}, passThroughOnException: () => {} };

/** One call to a release, with the administrator's cookies for the pages. */
async function on(release: "previous" | "new", path: string, init: { body?: string | Record<string, unknown>; headers?: Record<string, string> } = {}) {
  if (release === "new") return app.call(path, init.body, init.headers ?? {});
  const headers: Record<string, string> = { Cookie: [...app.jar].map(([k, v]) => `${k}=${v}`).join("; "), ...(init.headers ?? {}) };
  if (init.body !== undefined) {
    headers.Origin ??= ORIGIN;
    headers["Content-Type"] ??= "application/json";
  }
  return previous.fetch(new Request(new URL(path, ORIGIN), {
    method: init.body === undefined ? "GET" : "POST", headers, redirect: "manual",
    body: init.body === undefined ? undefined : typeof init.body === "string" ? init.body : JSON.stringify(init.body),
  }), app.env, context);
}

let address = 0;
const ask = async (release: "previous" | "new") => {
  const response = await on(release, "/api/auth/oauth2/bc-authorize", {
    body: new URLSearchParams({ login_hint: "admin@handoff.test", scope: "openid" }).toString(),
    headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: basic, "cf-connecting-ip": `198.51.100.${++address}` },
  });
  expect(response.status).toBe(200);
  const issued = await response.json() as { auth_req_id: string; verification_number?: string };
  return { ...issued, id: await sha256Hex(issued.auth_req_id) };
};
const poll = (release: "previous" | "new", authReqId: string) => on(release, "/api/auth/oauth2/token", {
  body: new URLSearchParams({ grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId }).toString(),
  headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: basic },
});
const migrate = (release: "previous" | "new") => on(release, "/_internal/migrate", { body: {}, headers: { Authorization: `Bearer ${app.env.MIGRATION_TOKEN}` } });
const status = (id: string) => (app.sqlite.query("SELECT status FROM oauth_ciba_requests WHERE auth_req_id_hash = ?").get(id) as { status: string } | null)?.status;

const fromNew = await ask("new");
let fromPrevious: Awaited<ReturnType<typeof ask>>;
let pendingFromPrevious: Awaited<ReturnType<typeof ask>>;

describe("back on the previous release", () => {
  test("its migration runs on the new schema", async () => {
    expect((await migrate("previous")).status).toBe(200);
    const columns = (app.sqlite.query("PRAGMA table_info(oauth_ciba_requests)").all() as Array<{ name: string }>).map((column) => column.name);
    expect(columns).toEqual(expect.arrayContaining(["verification_number", "number_options", "approved_device_id"]));
  });

  test("it starts requests, lists them with the new release's, decides and redeems them", async () => {
    fromPrevious = await ask("previous");
    pendingFromPrevious = await ask("previous");
    const listed = await on("previous", "/api/ciba/pending");
    expect(listed.status).toBe(200);
    const ids = ((await listed.json()) as { requests: Array<{ id: string }> }).requests.map((request) => request.id);
    expect(ids).toEqual(expect.arrayContaining([fromNew.id, fromPrevious.id, pendingFromPrevious.id]));
    const approved = await on("previous", "/api/ciba/decide", { body: { request: fromPrevious.id, decision: "approve" } });
    expect(await approved.json()).toEqual({ status: "approved" });
    const tokens = await poll("previous", fromPrevious.auth_req_id);
    expect(tokens.status).toBe(200);
    expect(await tokens.json()).toHaveProperty("access_token");
    expect(await (await on("previous", "/api/ciba/decide", { body: { request: fromNew.id, decision: "deny" } })).json()).toEqual({ status: "denied" });
  });
});

describe("forward again", () => {
  test("the new release migrates and approves its own requests as before", async () => {
    expect((await migrate("new")).status).toBe(200);
    const request = await ask("new");
    const listed = ((await (await on("new", "/api/ciba/pending")).json()) as { requests: Array<{ id: string; numbers: string[] }> }).requests;
    expect(listed.find((item) => item.id === request.id)?.numbers).toContain(request.verification_number);
    expect(await (await on("new", "/api/ciba/decide", { body: await phone.approve(request.id, request.verification_number!), headers: PHONE })).json()).toEqual({ status: "approved" });
    expect((await poll("new", request.auth_req_id)).status).toBe(200);
  });

  test("a request the previous release wrote can only be turned down", async () => {
    const listed = ((await (await on("new", "/api/ciba/pending")).json()) as { requests: Array<{ id: string; numbers: string[] }> }).requests;
    expect(listed.find((item) => item.id === pendingFromPrevious.id)?.numbers).toEqual([]);
    for (const number of ["10", "47", "99"]) {
      const response = await on("new", "/api/ciba/decide", { body: await phone.approve(pendingFromPrevious.id, number), headers: PHONE });
      expect(response.status).toBe(400);
    }
    expect(status(pendingFromPrevious.id)).toBe("pending");
    expect(await (await on("new", "/api/ciba/decide", { body: { request: pendingFromPrevious.id, decision: "deny" } })).json()).toEqual({ status: "denied" });
  });
});
