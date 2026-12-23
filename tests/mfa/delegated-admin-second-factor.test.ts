/** A delegated administrator owes a second factor wherever an administrator does, and is led to set one up. */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { checkOidcAccess } from "../../src/access/oidc-gate";
import { workpassClientId } from "../../src/auth/workpass";
import { harness, PASSWORD, totpNow } from "../security/hardening-harness";

const h = harness({ MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/mail", OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
const env = h.env as any;
const ROLES = [["auditor", "/api/admin/audit-events"], ["helpdesk", "/api/admin/users/:user/mfa"], ["app_admin", "/api/admin/applications"]] as const;
const realFetch = globalThis.fetch;
let sent: string[] = [];
const ids: Record<string, string> = {};

beforeAll(async () => {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (!String(input).startsWith("https://otp.test/")) return realFetch(input, init);
    sent.push(JSON.parse(String(init?.body)).otp);
    return new Response(null, { status: 204 });
  }) as typeof fetch;
  await h.setup("super");
  await h.db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES ('other', 'other', 'Other', 'oidc', 'another-app', 1, 'test', 'x', 'x')").run();
  for (const role of ["user", ...ROLES.map(([name]) => name)]) {
    const name = role.replace("_", "");
    const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email: `${name}@harden.test`, name: "Person", password: PASSWORD, role: "user", data: { username: name } } });
    ids[role] = ((await created.json()) as any).user.id;
    await h.db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind(role, ids[role]!).run();
  }
});
afterAll(() => { globalThis.fetch = realFetch; });
beforeEach(async () => {
  sent = [];
  delete env.MFA_REQUIRE;
  env.LOGIN_ALLOW_EMAIL_CODE = "on";
  await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
});

async function codeSignIn(role: string) {
  const b = h.browser();
  const post = async (path: string, body: unknown) => b.call(path, { method: "POST", body });
  const first = await (await post("/idp/idx/introspect", {})).json() as any;
  const { stateHandle } = await (await post("/idp/idx/identify", { identifier: `${role.replace("_", "")}@harden.test`, stateHandle: first.stateHandle })).json() as any;
  const asked = await (await post("/idp/idx/code/send", { stateHandle, channel: "email" })).json() as any;
  await new Promise((resolve) => setTimeout(resolve, 20));
  return post("/idp/idx/code/verify", { stateHandle: asked.stateHandle, code: sent[0] });
}

describe("an emailed code and nothing else", () => {
  test.each(ROLES.map(([role]) => role))("does not sign in a delegated administrator (%s)", async (role) => {
    const response = await codeSignIn(role);
    expect([response.status, ((await response.json()) as any).code]).toEqual([403, "code_not_enough"]);
  });
  test("still signs in an ordinary person", async () => {
    expect((await codeSignIn("user")).status).toBe(200);
  });
});

describe("a second factor required of administrators", () => {
  test.each(ROLES)("%s without one gets in by password, is led to set one up, and works on", async (role, path) => {
    const area = path.replace(":user", ids.user!);
    env.MFA_REQUIRE = "admins";
    const b = h.browser();
    expect((await b.signIn(role.replace("_", ""))).status).toBe(200);
    const session = await (await b.call("/api/auth/get-session")).json() as any;
    expect(session.user.id).toBe(ids[role]);
    // The portal opens, so the set-up screen can be reached; nothing else does.
    expect(await checkOidcAccess(env, await workpassClientId(env), session)).toBeNull();
    expect(await (await checkOidcAccess(env, "another-app", session))!.json()).toMatchObject({ reason: "mfa_required" });
    expect((await b.call(area)).status).toBe(403);
    const view = await (await b.call("/api/mfa/enrollment")).json() as any;
    expect(view).toMatchObject({ required: true, mustEnroll: true, verification: { blockedReason: null, steps: { secondMode: "email" } } });

    await h.passwordProof(b.token(), ids[role]!);
    expect((await b.call("/api/mfa/gate/code/start", { method: "POST", body: {} })).status).toBe(200);
    expect((await b.call("/api/mfa/gate/code/confirm", { method: "POST", body: { code: sent[0] } })).status).toBe(200);
    const enable = await b.call("/api/auth/two-factor/enable", { method: "POST", body: { method: "totp", password: PASSWORD } });
    expect(enable.status).toBe(200);
    const secret = new URL(((await enable.json()) as any).totpURI).searchParams.get("secret")!;
    expect((await b.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    expect((await b.call(area)).status).toBe(200);
    expect(await (await b.call("/api/mfa/enrollment")).json()).toMatchObject({ mustEnroll: false, enabled: true });
  });

  test("is not asked of an ordinary person", async () => {
    env.MFA_REQUIRE = "admins";
    const b = h.browser();
    await b.signIn("user");
    expect(await (await b.call("/api/mfa/enrollment")).json()).toMatchObject({ required: false, mustEnroll: false });
  });
});
