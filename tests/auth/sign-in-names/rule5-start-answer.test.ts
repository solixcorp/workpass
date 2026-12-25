/**
 * Rule 5: the answer to /api/opaque/auth/start looks the same for names that
 * exist and names that do not (status, fields, lengths, and what a fixed KE1
 * probe can compare).
 */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { KE2, OpaqueClient, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode } from "../../../src/auth/opaque";
import { performAccountLockdown } from "../../../src/security/account-lockdown";
import { PASSWORD_TRY_LIMIT } from "../../../src/auth/opaque-routes";
import { config, PASSWORD, setupHarness, signIn } from "./common";

const s = setupHarness();
const { h } = s;
const anonymous = h.browser();
beforeAll(async () => { await s.init("rule5admin"); });
beforeEach(async () => { await s.resetLimits(); });

async function probe() {
  const ke1 = await new OpaqueClient(config, ScryptMemHardFn).authInit("not-the-password");
  if (ke1 instanceof Error) throw ke1;
  return base64Encode(Uint8Array.from(ke1.serialize()));
}

async function answer(username: string, ke1: string, loginHint = true) {
  const response = await anonymous.call("/api/opaque/auth/start", { method: "POST", body: { username, ke1, loginHint } });
  const text = await response.text();
  let body: Record<string, unknown> = {};
  try { body = JSON.parse(text); } catch { /* not JSON */ }
  const headers = [...response.headers.keys()].filter((key) => key !== "set-cookie" && !key.startsWith("x-")).sort();
  const evaluation = typeof body.ke2 === "string"
    ? base64Encode(Uint8Array.from(KE2.deserialize(config, Array.from(base64Decode(body.ke2))).response.evaluation)) : null;
  return {
    status: response.status, headers, keys: Object.keys(body).sort(),
    lengths: Object.fromEntries(Object.entries(body).filter(([key]) => key !== "credentialIdentifier" && key !== "transcriptId").map(([key, value]) => [key, String(value).length])),
    echoed: body.credentialIdentifier, evaluation,
  };
}

describe("shape", () => {
  test("every kind of known name answers like an unknown one", async () => {
    // A login name with its own record; one without; a banned account; a locked-down one; one owing MFA.
    const withRecord = await s.person("r5rec@company.test", "r5rec");
    expect((await signIn(h.browser(), withRecord.email)).added).toEqual(["r5rec"]);
    await s.person("r5none@company.test", "r5none");
    const banned = await s.person("r5ban@company.test", "r5ban");
    expect((await h.admin.call("/api/auth/admin/ban-user", { method: "POST", body: { userId: banned.id } })).status).toBe(200);
    const locked = await s.person("r5lock@company.test", "r5lock");
    await performAccountLockdown({ env: h.env, userId: locked.id, actorUserId: h.adminId(), source: "admin", reason: "review" });
    await s.person("r5nopass@company.test", "r5nopass", { enrolled: false });
    const ke1 = await probe();
    const reference = await answer("r5nobody", ke1);
    const referenceMail = await answer("r5nobody@company.test", ke1);
    expect(reference.status).toBe(200);
    for (const name of ["r5rec@company.test", "r5rec", "r5none", "r5none@company.test", "r5ban", "r5ban@company.test",
      "r5lock", "r5lock@company.test", "r5nopass", "r5nopass@company.test"]) {
      await s.resetLimits();
      const known = await answer(name, ke1);
      const unknown = name.includes("@") ? referenceMail : reference;
      expect({ status: known.status, headers: known.headers, keys: known.keys, lengths: known.lengths }, name)
        .toEqual({ status: unknown.status, headers: unknown.headers, keys: unknown.keys, lengths: unknown.lengths });
      expect(known.echoed).toBe(name);
      // Without a hint, too.
      const bare = await answer(name, ke1, false);
      const bareUnknown = await answer(name.includes("@") ? "r5nobody2@company.test" : "r5nobody2", ke1, false);
      expect({ keys: bare.keys, lengths: bare.lengths }, name).toEqual({ keys: bareUnknown.keys, lengths: bareUnknown.lengths });
    }
  });

  test("past the try limit, known and unknown names are refused alike", async () => {
    const account = await s.person("r5limit@company.test", "r5limit");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["r5limit"]);
    const ke1 = await probe();
    const results: Record<string, { status: number; keys: string[] }> = {};
    for (const name of ["r5limit", "r5nolimit"]) {
      for (let i = 0; i < PASSWORD_TRY_LIMIT; i++) await answer(name, ke1);
      const over = await answer(name, ke1);
      results[name] = { status: over.status, keys: over.keys };
    }
    expect(results.r5limit).toEqual(results.r5nolimit!);
  });
});

describe("what a fixed KE1 can compare", () => {
  test("a name's evaluation does not depend on whether it exists or on the account's other names", async () => {
    const ke1 = await probe();
    const before = await answer("r5later", ke1);
    const account = await s.person("r5later@company.test", "r5later");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["r5later"]);
    expect((await answer("r5later", ke1)).evaluation).toBe(before.evaluation);
    expect((await answer("r5later", ke1)).evaluation).not.toBe((await answer("r5later@company.test", ke1)).evaluation);
  });

  test("after an administrator replaces every name, the new address is answered under the old one only until the next sign-in", async () => {
    const account = await s.person("r5old@company.test", "r5oldlogin");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["r5oldlogin"]);
    const ke1 = await probe();
    const freshNew = await answer("r5new@company.test", ke1, false);
    expect((await s.adminProfile(account.id, { email: "r5new@company.test", username: "r5newlogin" })).status).toBe(200);
    // The owner keeps this documented window (docs/api/backend-api-v1.md, "The
    // one window"): no current name has a record, so the address is evaluated
    // under the old one, even without a hint, and can be linked to it. That
    // keeps the password working after an administrator's change.
    const now = await answer("r5new@company.test", ke1, false);
    expect({ sameAsBefore: now.evaluation === freshNew.evaluation, sameAsOld: now.evaluation === (await answer("r5old@company.test", ke1, false)).evaluation })
      .toEqual({ sameAsBefore: false, sameAsOld: true });
    // A login name is never answered under another name.
    expect((await answer("r5newlogin", ke1, false)).evaluation).not.toBe((await answer("r5old@company.test", ke1, false)).evaluation);
    // The next sign-in gives the new names their own records and closes the window.
    expect((await signIn(h.browser(), "r5new@company.test")).added.sort()).toEqual(["r5new@company.test", "r5newlogin"]);
    expect((await answer("r5new@company.test", ke1, false)).evaluation).toBe(freshNew.evaluation);
  });
});

void PASSWORD;
