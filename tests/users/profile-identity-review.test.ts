import { afterAll, beforeAll, expect, spyOn, test } from "bun:test";
import { KE2, OpaqueClient, OpaqueServer, RegistrationRequest, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { symmetricEncrypt } from "better-auth/crypto";
import { createAuth } from "../../src/auth/config";
import { base64Decode, base64Encode, opaqueConfig, opaqueServer } from "../../src/auth/opaque";
import { opaqueLoginClient } from "../../src/auth/opaque-login-hint";
import { PASSWORD_TRY_LIMIT, storeCredentialRecord } from "../../src/auth/opaque-routes";
import { reconcileGroupRules } from "../../src/groups/rules-engine";
import { CODE_FAILURE_LIMIT } from "../../src/security/code-attempts";
import { harness, ORIGIN, PASSWORD, totpNow } from "../security/hardening-harness";

const scimToken = "scim-test-token-0123456789abcdef-0123456789abcdef";
const h = harness({
  OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@company.test", INBOUND_SCIM_BEARER_TOKEN: scimToken,
  MFA_SMS_WEBHOOK_URL: "https://sms.test/send",
});
const mail: Array<{ to: string; text: string }> = [];
const texts: Array<{ to: string; code: string }> = [];
const realFetch = globalThis.fetch;
Object.assign(h.env, { EMAIL: { async send(message: typeof mail[number]) { mail.push(message); return { messageId: "mail" }; } } });
const config = opaqueConfig();
const decodeKe2 = (ke2: string) => KE2.deserialize(config, Array.from(base64Decode(ke2)));
const scim = (method: string, path: string, body?: unknown) => h.browser().call(`/scim/v2${path}`, {
  method, body, headers: { Authorization: `Bearer ${scimToken}` },
});
const scimLookup = (username: string) => scim("GET", `/Users?${new URLSearchParams({ filter: `userName eq "${username}"` })}`);
const profile = (userId: string, body: object) => h.admin.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body });
const rename = (browser: ReturnType<typeof h.browser>, username: string) => browser.call("/api/me/username", { method: "PUT", body: { username } });
const emailCode = (browser: ReturnType<typeof h.browser>, email: string) => browser.call("/api/me/email/send-code", { method: "POST", body: { email } });
const verifyEmail = (browser: ReturnType<typeof h.browser>, code: string) => browser.call("/api/me/email/verify", { method: "POST", body: { code } });
const lastCode = () => /\b\d{6}\b/.exec(mail.at(-1)!.text)![0];

async function member(username: string, email = `${username}@company.test`) {
  const response = await h.admin.call("/api/auth/admin/create-user", {
    method: "POST", body: { email, name: username, password: PASSWORD, data: { username } },
  });
  expect(response.status).toBe(200);
  const { user: { id } } = await response.json() as { user: { id: string } };
  const browser = h.browser();
  expect((await browser.signIn(username)).status).toBe(200);
  return { id, browser, email };
}

beforeAll(async () => {
  await h.setup("identityreviewadmin");
  for (const field of ["email", "username", "name"]) {
    expect((await h.admin.call(`/api/admin/settings/profile.self_edit_${field}`, { method: "PUT", body: { value: "on" } })).status).toBe(200);
  }
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url !== "https://sms.test/send") throw new Error("Unexpected outbound request");
    texts.push(JSON.parse(String(init?.body)));
    return Response.json({});
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; });

test("inbound SCIM locks self-service names, ignores an earlier self-assigned name, and reports conflicts", async () => {
  const person = await member("scimmember");
  await h.passwordProof(person.browser.token(), person.id);
  expect((await rename(person.browser, "provisioned-name")).status).toBe(200);
  h.env.ENABLE_INBOUND_SCIM = "true";
  try {
    expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ editable: { username: false } });
    const blocked = await rename(person.browser, "another-name");
    expect(blocked.status).toBe(403);
    expect(await blocked.json()).toMatchObject({ reason: "field_locked", field: "username" });
    expect(await (await scimLookup("provisioned-name")).json()).toMatchObject({ totalResults: 0, Resources: [] });
    const requested = { userName: "PROVISIONED-NAME", name: { formatted: "Directory User" }, emails: [{ value: "directory@company.test" }] };
    const collision = await scim("POST", "/Users", requested);
    expect(collision.status).toBe(409);
    expect(await collision.json()).toMatchObject({ status: "409" });
    expect((await profile(person.id, { username: "managed-name" })).status).toBe(200);
    expect(await (await scimLookup("MANAGED-NAME")).json()).toMatchObject({ totalResults: 1, Resources: [{ id: person.id }] });
    // An administrator's rename reserves nothing, so the directory may now assign the name.
    expect((await scim("POST", "/Users", requested)).status).toBe(201);

    for (const method of ["PUT", "PATCH"]) {
      const oldEmail = `${method.toLowerCase()}@provisioning.test`;
      const newEmail = `new-${oldEmail}`;
      const created = await scim("POST", "/Users", { userName: oldEmail, name: { formatted: "Provisioned User" } });
      expect(created.status).toBe(201);
      const { id } = await created.json() as { id: string };
      const change = await scim(method, `/Users/${id}`, method === "PUT"
        ? { userName: oldEmail, name: { formatted: "Provisioned User" }, emails: [{ value: newEmail }] }
        : { Operations: [{ op: "replace", path: "emails", value: [{ value: newEmail }] }] });
      expect(change.status).toBe(200);
      expect(await change.json()).toMatchObject({ userName: newEmail, emails: [{ value: newEmail }] });
      expect(await (await scimLookup(oldEmail)).json()).toMatchObject({ totalResults: 0 });
      expect(await (await scimLookup(newEmail)).json()).toMatchObject({ totalResults: 1, Resources: [{ id }] });
      expect(await h.db.prepare('SELECT username, "displayUsername" FROM "user" WHERE id = ?').bind(id).first()).toEqual({ username: null, displayUsername: null });
      expect((await scim("PATCH", `/Users/${id}`, { Operations: [{ op: "replace", path: "userName", value: "managed-name" }] })).status).toBe(409);
    }
    expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ name: "scimmember", email: person.email, login: "managed-name" });
  } finally {
    h.env.ENABLE_INBOUND_SCIM = "false";
  }
});

test("LDAP deactivates the linked account after its mailbox changes and preserves the current profile", async () => {
  const person = await member("ldapmember");
  const connector = await h.admin.call("/api/admin/directory-connectors", {
    method: "POST", body: { name: "LDAP", slug: "identity-ldap", kind: "openldap" },
  });
  expect(connector.status).toBe(201);
  const { agentToken } = await connector.json() as { agentToken: string };
  const sync = (active: boolean, name = "ldapmember") => h.browser().call("/api/connectors/directory/sync", {
    method: "POST", headers: { Authorization: `Bearer ${agentToken}` },
    body: { users: [{ externalId: "linked-id", email: person.email, name, active }] },
  });
  expect(await (await sync(true)).json()).toMatchObject({ updated: 1, deactivated: 0 });
  await h.passwordProof(person.browser.token(), person.id);
  const nextEmail = "changed-ldap@company.test";
  expect((await emailCode(person.browser, nextEmail)).status).toBe(200);
  expect((await verifyEmail(person.browser, lastCode())).status).toBe(200);
  const replacement = await member("ldapreplacement", person.email);
  const deactivated = await sync(false, "Directory Profile");
  expect(deactivated.status).toBe(200);
  expect(await deactivated.json()).toMatchObject({ updated: 0, deactivated: 1, skipped: 1 });
  expect(await h.db.prepare('SELECT email, name, banned FROM "user" WHERE id = ?').bind(person.id).first())
    .toEqual({ email: nextEmail, name: "ldapmember", banned: 1 });
  expect((await person.browser.call("/api/me/profile")).status).toBe(401);
  expect((await replacement.browser.call("/api/me/profile")).status).toBe(200);
});

test("new phone proof is required on both calls and impersonation cannot change any sign-in identifier", async () => {
  const person = await member("phonemember");
  const requested = { phoneNumber: "01099998888" };
  const phone = (browser: ReturnType<typeof h.browser>, action: string, body: object) => browser.call(`/api/me/phone/${action}`, { method: "POST", body });
  for (const result of [await phone(person.browser, "send-code", requested), await phone(person.browser, "verify", { ...requested, code: "123456" })]) {
    expect(result.status).toBe(403);
    expect(await result.json()).toMatchObject({ reason: "verification_required", code: "verification_required" });
  }
  expect(await h.db.prepare("SELECT 1 FROM phone_verifications WHERE user_id = ?").bind(person.id).first()).toBeNull();
  expect((await profile(person.id, { phoneNumber: "01011112222" })).status).toBe(200);
  // A number from before administrators' numbers counted as verified.
  await h.db.prepare('UPDATE "user" SET "phoneNumberVerified" = 0 WHERE id = ?').bind(person.id).run();
  expect((await h.admin.call("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: person.id } })).status).toBe(200);
  try {
    await h.passwordProof(h.admin.token(), person.id);
    expect(await (await h.admin.call("/api/me/profile")).json()).toMatchObject({ editable: { phoneNumber: false, email: false, username: false } });
    for (const response of [
      await phone(h.admin, "send-code", requested), await phone(h.admin, "verify", { ...requested, code: "123456" }),
      await phone(h.admin, "send-code", {}), await phone(h.admin, "verify", { code: "123456" }),
      await h.admin.call("/api/me/profile", { method: "PUT", body: { phoneNumber: null } }),
      await emailCode(h.admin, "impersonated@company.test"), await verifyEmail(h.admin, "123456"), await rename(h.admin, "impersonated-name"),
    ]) {
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ reason: "impersonation_not_allowed" });
    }
  } finally {
    expect((await h.admin.call("/api/auth/admin/stop-impersonating", { method: "POST", body: {} })).status).toBe(200);
  }
  expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ phoneNumber: "01011112222", phoneVerified: false, email: person.email, login: "phonemember" });
  expect(texts).toHaveLength(0);
  await h.passwordProof(person.browser.token(), person.id);
  expect((await phone(person.browser, "send-code", requested)).status).toBe(200);
  expect(texts.at(-1)).toMatchObject({ to: requested.phoneNumber });
  const answer = { ...requested, code: texts.at(-1)!.code };
  await h.db.prepare("UPDATE mfa_enroll_gates SET password_at = 0 WHERE session_token = ?").bind(person.browser.token()).run();
  const expired = await phone(person.browser, "verify", answer);
  expect(expired.status).toBe(403);
  expect(await expired.json()).toMatchObject({ reason: "verification_required" });
  await h.passwordProof(person.browser.token(), person.id);
  expect(await (await phone(person.browser, "verify", answer)).json()).toEqual({ verified: true });
  expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ phoneNumber: requested.phoneNumber, phoneVerified: true });
});

test("a self-service rename holds the released name for its owner for 90 days; administrators may assign it", async () => {
  const owner = await member("releasedname");
  const other = await member("anothermember");
  const third = await member("thirdmember");
  for (const person of [owner, other, third]) await h.passwordProof(person.browser.token(), person.id);
  const reservation = (username: string) => h.db.prepare("SELECT owner_id AS ownerId FROM profile_username_reservations WHERE username = ?").bind(username).first();
  expect((await rename(owner.browser, "newownername")).status).toBe(200);
  expect(await reservation("releasedname")).toEqual({ ownerId: owner.id });
  const conflict = await rename(other.browser, "RELEASEDNAME");
  expect(conflict.status).toBe(409);
  expect(await conflict.json()).toMatchObject({ reason: "username_conflict" });
  expect(await (await rename(owner.browser, "releasedname")).json()).toEqual({ saved: true, username: "releasedname" });
  expect(await reservation("releasedname")).toBeNull();
  expect(await reservation("newownername")).toEqual({ ownerId: owner.id });

  // An administrator overrides a reservation, and the assignment ends it.
  expect((await rename(owner.browser, "ownerfinal")).status).toBe(200);
  expect((await profile(other.id, { username: "releasedname" })).status).toBe(200);
  expect(await reservation("releasedname")).toBeNull();
  // An administrator's rename reserves nothing.
  expect((await profile(other.id, { username: "anothermember" })).status).toBe(200);
  expect(await reservation("releasedname")).toBeNull();

  // After 90 days the name is free for anyone.
  await h.db.prepare("UPDATE profile_username_reservations SET reserved_at = ? WHERE username = 'newownername'")
    .bind(new Date(Date.now() - 89 * 24 * 60 * 60 * 1000).toISOString()).run();
  expect((await rename(third.browser, "newownername")).status).toBe(409);
  await h.db.prepare("UPDATE profile_username_reservations SET reserved_at = ? WHERE username = 'newownername'")
    .bind(new Date(Date.now() - 91 * 24 * 60 * 60 * 1000).toISOString()).run();
  expect(await (await rename(third.browser, "newownername")).json()).toEqual({ saved: true, username: "newownername" });

  for (let attempt = 1; attempt < 10; attempt++) expect((await rename(other.browser, "anothermember")).status).toBe(200);
  const limited = await rename(other.browser, "newothername");
  expect(limited.status).toBe(429);
  const result = await limited.json() as { reason: string; retryAfterSeconds: number };
  expect(result.reason).toBe("too_many");
  expect(result.retryAfterSeconds).toBeGreaterThan(0);
  expect(limited.headers.get("Retry-After")).toBe(String(result.retryAfterSeconds));
  expect(await (await other.browser.call("/api/me/profile")).json()).toMatchObject({ login: "anothermember" });
});

test("reservations end with the account and never stop SCIM or administrator creation", async () => {
  const squatter = await member("squatter");
  const hire = await member("newhire");
  await h.passwordProof(squatter.browser.token(), squatter.id);
  for (const name of ["jane.doe", "john.smith", "squatter2"]) expect((await rename(squatter.browser, name)).status).toBe(200);
  expect((await profile(hire.id, { username: "jane.doe" })).status).toBe(200);
  h.env.ENABLE_INBOUND_SCIM = "true";
  try {
    const created = await scim("POST", "/Users", { userName: "john.smith", name: { formatted: "John Smith" }, emails: [{ value: "john.smith@company.test" }] });
    expect(created.status).toBe(201);
  } finally {
    h.env.ENABLE_INBOUND_SCIM = "false";
  }
  const reserved = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: {
    email: "squatter.again@company.test", name: "Squatter", password: PASSWORD, data: { username: "squatter" },
  } });
  expect(reserved.status).toBe(200);
  expect((await rename(squatter.browser, "keptname")).status).toBe(200);
  expect(await h.db.prepare("SELECT username FROM profile_username_reservations WHERE owner_id = ?").bind(squatter.id).all())
    .toMatchObject({ results: [{ username: "squatter2" }] });
  // Administrator removal is switched off for now; whichever path deletes the row also ends its reservations.
  await h.db.prepare('DELETE FROM "user" WHERE id = ?').bind(squatter.id).run();
  expect(await h.db.prepare("SELECT 1 FROM profile_username_reservations WHERE owner_id = ?").bind(squatter.id).first()).toBeNull();
});

test("Better Auth create-user answers a legacy case variant with 409", async () => {
  const legacy = await member("legacycase");
  await h.db.prepare('UPDATE "user" SET email = ?, username = ? WHERE id = ?').bind("LegacyCase@Company.test", "LegacyCase", legacy.id).run();
  for (const [email, username, code] of [
    ["legacycase@company.test", "freshname", "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"],
    ["fresh@company.test", "legacycase", "USERNAME_IS_ALREADY_TAKEN"],
  ]) {
    const response = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email, name: "Fresh", password: PASSWORD, data: { username } } });
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ code });
  }
});

test("a new email-domain group match is refused only after mailbox proof and administrators can assign it", async () => {
  const person = await member("partnercandidate", "candidate@outside.test");
  const now = new Date().toISOString();
  await h.db.prepare(`INSERT INTO directory_groups (id, name, description, created_by, created_at, updated_at)
    VALUES ('partner-group', 'Partners', '', ?, ?, ?)`).bind(h.adminId(), now, now).run();
  await h.db.prepare(`INSERT INTO directory_group_rules (id, name, conditions_json, match_mode, target_group_ids,
    excluded_user_ids, remove_when_unmatched, enabled, created_by, created_at, updated_at)
    VALUES ('partner-rule', 'Partners', ?, 'all', '["partner-group"]', '[]', 1, 1, ?, ?, ?)`)
    .bind(JSON.stringify([{ field: "emailDomain", operator: "eq", value: "partner.test" }, { field: "name", operator: "eq", value: "partnercandidate" }]), h.adminId(), now, now).run();
  await h.passwordProof(person.browser.token(), person.id);
  const proposed = "new@partner.test";
  expect(await (await emailCode(person.browser, proposed)).json()).toEqual({ sent: true, expiresInSeconds: 600 });
  expect(mail.at(-1)?.to).toBe(proposed);
  const code = lastCode();
  expect(await (await verifyEmail(person.browser, code === "000000" ? "000001" : "000000")).json()).toMatchObject({ reason: "wrong" });
  const blocked = await verifyEmail(person.browser, code);
  expect(blocked.status).toBe(403);
  expect(await blocked.json()).toMatchObject({ reason: "email_group_rule_conflict" });
  expect(await (await verifyEmail(person.browser, code)).json()).toMatchObject({ reason: "no_code" });
  await reconcileGroupRules(h.env, { userId: person.id });
  const membership = () => h.db.prepare("SELECT group_id FROM directory_group_members WHERE user_id = ?").bind(person.id).first();
  expect(await membership()).toBeNull();
  expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ email: person.email });
  expect((await profile(person.id, { email: proposed })).status).toBe(200);
  await reconcileGroupRules(h.env, { userId: person.id });
  expect(await membership()).toEqual({ group_id: "partner-group" });
  await h.passwordProof(person.browser.token(), person.id);
  expect((await emailCode(person.browser, "other@partner.test")).status).toBe(200);
  expect(await (await verifyEmail(person.browser, lastCode())).json()).toEqual({ verified: true, email: "other@partner.test" });
});

async function groupRule(id: string, conditions: object[]) {
  const now = new Date().toISOString();
  await h.db.prepare(`INSERT INTO directory_groups (id, name, description, created_by, created_at, updated_at) VALUES (?, ?, '', ?, ?, ?)`)
    .bind(`${id}-group`, id, h.adminId(), now, now).run();
  await h.db.prepare(`INSERT INTO directory_group_rules (id, name, conditions_json, match_mode, target_group_ids,
    excluded_user_ids, remove_when_unmatched, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, 'all', ?, '[]', 1, 1, ?, ?, ?)`)
    .bind(id, id, JSON.stringify(conditions), JSON.stringify([`${id}-group`]), h.adminId(), now, now).run();
  return () => h.db.prepare("UPDATE directory_group_rules SET enabled = 0 WHERE id = ?").bind(id).run();
}
const groupsOf = async (userId: string) => (await h.db.prepare("SELECT group_id FROM directory_group_members WHERE user_id = ?")
  .bind(userId).all<{ group_id: string }>()).results.map(({ group_id }) => group_id);

test("a self-service email change that would join or leave any rule is refused after mailbox proof", async () => {
  const joining = await member("emailrulejoin", "join@outside.test");
  const leaving = await member("emailruleleave", "leave@insiders.test");
  const disable = [
    await groupRule("partners-by-email", [{ field: "email", operator: "endsWith", value: "@partners.test" }]),
    await groupRule("insiders-by-domain", [{ field: "emailDomain", operator: "eq", value: "insiders.test" }]),
  ];
  try {
    await reconcileGroupRules(h.env, { userId: leaving.id });
    expect(await groupsOf(leaving.id)).toEqual(["insiders-by-domain-group"]);
    for (const [person, proposed] of [[joining, "join@partners.test"], [leaving, "leave@outside.test"]] as const) {
      await h.passwordProof(person.browser.token(), person.id);
      expect((await emailCode(person.browser, proposed)).status).toBe(200);
      const refused = await verifyEmail(person.browser, lastCode());
      expect(refused.status).toBe(403);
      expect(await refused.json()).toMatchObject({ reason: "email_group_rule_conflict" });
      expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ email: person.email });
    }
    // A change that keeps every rule's result goes through (after the one-minute resend wait).
    await h.db.prepare("UPDATE profile_email_changes SET sent_at = '2000-01-01T00:00:00.000Z' WHERE user_id = ?").bind(leaving.id).run();
    await h.passwordProof(leaving.browser.token(), leaving.id);
    expect((await emailCode(leaving.browser, "moved@insiders.test")).status).toBe(200);
    expect(await (await verifyEmail(leaving.browser, lastCode())).json()).toEqual({ verified: true, email: "moved@insiders.test" });
    expect((await profile(joining.id, { email: "join@partners.test" })).status).toBe(200);
    await reconcileGroupRules(h.env, { userId: joining.id });
    expect(await groupsOf(joining.id)).toEqual(["partners-by-email-group"]);
  } finally {
    for (const off of disable) await off();
  }
});

test("a self-service name change that would join or leave any rule is refused; administrators may make it", async () => {
  const joining = await member("namerulejoin");
  const leaving = await member("nameruleleave");
  const disable = await groupRule("finance-by-name", [{ field: "name", operator: "endsWith", value: "(Finance)" }]);
  try {
    expect((await profile(leaving.id, { name: "Lee (Finance)" })).status).toBe(200);
    for (const [person, name] of [[joining, "Mallory (Finance)"], [leaving, "Lee"]] as const) {
      const refused = await person.browser.call("/api/me/profile", { method: "PUT", body: { name } });
      expect(refused.status).toBe(403);
      expect(await refused.json()).toMatchObject({ reason: "name_group_rule_conflict" });
    }
    expect(await h.db.prepare('SELECT name FROM "user" WHERE id = ?').bind(joining.id).first()).toEqual({ name: "namerulejoin" });
    expect((await leaving.browser.call("/api/me/profile", { method: "PUT", body: { name: "Lee Kim (Finance)" } })).status).toBe(200);
    expect((await joining.browser.call("/api/me/profile", { method: "PUT", body: { name: "Mallory" } })).status).toBe(200);
    expect((await profile(joining.id, { name: "Mallory (Finance)" })).status).toBe(200);
    await reconcileGroupRules(h.env, { userId: joining.id });
    expect(await groupsOf(joining.id)).toEqual(["finance-by-name-group"]);
  } finally {
    await disable();
  }
});

test("one account cannot use up another person's budget for a phone number", async () => {
  const attacker = await member("phoneattacker");
  const victim = await member("phonevictim");
  const victimPhone = "01077776666";
  let refused: Response | null = null;
  for (let i = 0; i < 20 && !refused; i++) {
    await h.passwordProof(attacker.browser.token(), attacker.id);
    await h.db.prepare("UPDATE phone_verifications SET sent_at = '2000-01-01T00:00:00.000Z', window_start = '2000-01-01T00:00:00.000Z' WHERE user_id = ?").bind(attacker.id).run();
    // Hours pass: the hourly budgets and the attacker's own daily one start again; the daily per-destination ones stay.
    await h.db.prepare(`DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'profile-phone-account%'
      OR budget_key LIKE 'profile-phone-destination-account:%' OR budget_key LIKE 'profile-phone-destination:%'`).run();
    const response = await attacker.browser.call("/api/me/phone/send-code", { method: "POST", body: { phoneNumber: victimPhone } });
    if (response.status !== 200) refused = response;
  }
  expect(refused?.status).toBe(429);
  expect(await refused!.json()).toMatchObject({ reason: "too_many" });
  // The refused send spent none of the attacker's other budgets.
  expect(await h.db.prepare("SELECT 1 FROM fingerprint_lookup_limits WHERE budget_key IN (?, ?)")
    .bind(`profile-phone-account:${attacker.id}`, `profile-phone-account-day:${attacker.id}`).first()).toBeNull();
  await h.passwordProof(victim.browser.token(), victim.id);
  expect((await victim.browser.call("/api/me/phone/send-code", { method: "POST", body: { phoneNumber: victimPhone } })).status).toBe(200);
  expect(texts.at(-1)).toMatchObject({ to: victimPhone });
});

test("migration preserves legacy duplicate-case rows and an administrator can resolve them", async () => {
  const first = await member("legacyone");
  const second = await member("legacytwo");
  for (const name of ["user_case_unique_email_update", "user_case_unique_username_update"]) {
    await h.db.prepare(`DROP TRIGGER ${name}`).run();
  }
  await h.db.prepare('UPDATE "user" SET email = ?, username = ? WHERE id = ?').bind(first.email.toUpperCase(), "LegacyOne", second.id).run();
  expect((await h.admin.call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${h.env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await profile(second.id, { name: "Renamed Legacy User" })).status).toBe(200);
  expect((await profile(second.id, { email: second.email, username: "legacyresolved" })).status).toBe(200);
  expect(await h.db.prepare('SELECT name, email, username FROM "user" WHERE id = ?').bind(second.id).first())
    .toEqual({ name: "Renamed Legacy User", email: second.email, username: "legacyresolved" });
});

test("parallel proofs of the same mailbox commit to one account", async () => {
  const first = await member("mailracefirst");
  const second = await member("mailracesecond");
  const mailbox = "mailrace@company.test";
  const pending = [];
  for (const person of [first, second]) {
    await h.passwordProof(person.browser.token(), person.id);
    expect((await emailCode(person.browser, mailbox)).status).toBe(200);
    pending.push({ browser: person.browser, code: lastCode() });
  }
  const responses = await Promise.all(pending.map(({ browser, code }) => verifyEmail(browser, code)));
  expect(responses.map(({ status }) => status).sort()).toEqual([200, 409]);
  expect(await responses.find(({ status }) => status === 409)!.json()).toMatchObject({ reason: "email_conflict" });
  expect(await h.db.prepare('SELECT COUNT(*) AS count FROM "user" WHERE email = ?').bind(mailbox).first()).toEqual({ count: 1 });
});

test("Better Auth cannot bypass profile writes or accept a preverified administrator-assigned phone", async () => {
  const person = await member("authpaths");
  for (const path of ["update-user", "update-user/", "/update-user", "%75pdate-user", "UPDATE-USER", "change-email/",
    "send-verification-email/", "verify-email/", "phone-number/verify", "phone-number/verify/", "/phone-number/verify", "sign-up/email"]) {
    const response = await person.browser.call(`/api/auth/${path}`, { method: "POST", body: {
      name: "Changed", username: "changed-name", newEmail: "other@company.test", email: "other@company.test",
      phoneNumber: "01012121212", code: "123456", password: PASSWORD,
    } });
    expect(response.status, path).toBeGreaterThanOrEqual(400);
  }
  for (const path of ["admin/update-user", "admin/update-user/", "/admin/update-user"]) {
    const response = await h.admin.call(`/api/auth/${path}`, { method: "POST", body: { userId: person.id, data: { email: "other@company.test", phoneNumberVerified: true } } });
    expect(response.status, path).toBeGreaterThanOrEqual(400);
  }
  const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: {
    email: "unverified@company.test", name: "Assigned Phone", password: PASSWORD,
    data: { phoneNumber: "01044445555", phoneNumberVerified: true },
  } });
  expect(created.status).toBe(200);
  expect(await h.db.prepare('SELECT "phoneNumberVerified" AS verified FROM "user" WHERE email = ?').bind("unverified@company.test").first())
    .toEqual({ verified: 0 });
  expect(await (await person.browser.call("/api/me/profile")).json()).toMatchObject({ name: "authpaths", email: person.email, login: "authpaths", phoneNumber: null, phoneVerified: false });
});

test("OPAQUE answers every typed name under that name, with or without login hints, and counts tries per typed name", async () => {
  const username = "opaquealiases";
  const person = await member(username);
  const registration = new OpaqueClient(config, ScryptMemHardFn);
  const request = await registration.registerInit(PASSWORD);
  if (request instanceof Error) throw request;
  const { server } = await opaqueServer(h.env);
  const registered = await server.registerInit(RegistrationRequest.deserialize(config, request.serialize()), person.email);
  if (registered instanceof Error) throw registered;
  const record = await registration.registerFinish(registered, ORIGIN, person.email);
  if (record instanceof Error) throw record;
  await storeCredentialRecord(h.env, person.id, person.email, Uint8Array.from(record.record.serialize()));

  const anonymous = h.browser();
  for (const name of [username, "nobodyhere"]) {
    expect((await anonymous.call("/api/auth/is-username-available", { method: "POST", body: { username: name } })).status).toBe(404);
  }
  const client = opaqueLoginClient(config);
  const ke1 = await client.start(PASSWORD);
  if (ke1 instanceof Error) throw ke1;
  const wire = base64Encode(ke1.serialize());
  const start = (name: string, loginHint: boolean, authenticatorCode?: string, message = wire) => anonymous.call("/api/opaque/auth/start", {
    method: "POST", body: { username: name, ke1: message, loginHint, authenticatorCode },
  });
  async function exchange(name: string, hint: boolean, authenticatorCode?: string) {
    const authInit = spyOn(OpaqueServer.prototype, "authInit");
    try {
      const response = await start(name, hint, authenticatorCode);
      expect(response.status).toBe(200);
      const body = await response.json() as { ke2: string; loginHint?: string; serverIdentity: string; transcriptId: string; credentialIdentifier: string };
      // The OPRF key comes from the identifier: a login name is never answered under the address.
      expect(authInit.mock.calls.map(([, , identifier]) => identifier)).toEqual([name]);
      expect(body.credentialIdentifier).toBe(name);
      if (hint) expect(body.loginHint).toHaveLength(1406);
      else expect(body.loginHint).toBeUndefined();
      return body;
    } finally {
      authInit.mockRestore();
    }
  }
  await exchange(username, false);
  const known = await exchange(username, true);
  const unknown = await exchange("unregistered-name", true);
  expect(Object.keys(known).sort()).toEqual(Object.keys(unknown).sort());
  expect(known.ke2).toHaveLength(unknown.ke2.length);

  // Anonymous starts on the login name spend only that typed name's budget.
  for (let i = 2; i < PASSWORD_TRY_LIMIT; i++) expect((await start(username, false)).status).toBe(200);
  const spent = await start(username, true);
  expect(spent.status).toBe(403);
  expect(await spent.json()).toMatchObject({ code: "authenticator_required" });
  // The owner still signs in with the right password under the email.
  const signIn = async () => {
    const owner = opaqueLoginClient(config);
    const ownerKe1 = await owner.start(PASSWORD);
    if (ownerKe1 instanceof Error) throw ownerKe1;
    const started = await start(person.email, true, undefined, base64Encode(ownerKe1.serialize()));
    expect(started.status).toBe(200);
    const login = await started.json() as typeof known;
    const finish = await owner.finish(decodeKe2(login.ke2), ORIGIN, person.email, login.transcriptId, base64Decode(login.loginHint!));
    if (finish instanceof Error) throw finish;
    return await anonymous.call("/api/opaque/auth/finish", { method: "POST", body: {
      username: person.email, transcriptId: login.transcriptId, ke3: base64Encode(finish.ke3.serialize()),
    } });
  };
  expect((await signIn()).status).toBe(200);

  // Wrong authenticator codes typed with the login name lock only that name.
  const secret = "JBSWY3DPEHPK3PXP";
  const { secretConfig } = await createAuth(h.env).$context;
  await h.db.prepare('INSERT INTO "twoFactor" (id, secret, "backupCodes", "userId", verified) VALUES (?, ?, ?, ?, 1)')
    .bind(crypto.randomUUID(), await symmetricEncrypt({ key: secretConfig, data: `base32:${secret}` }), "[]", person.id).run();
  await h.db.prepare('UPDATE "user" SET "twoFactorEnabled" = 1 WHERE id = ?').bind(person.id).run();
  for (let i = 0; i < CODE_FAILURE_LIMIT; i++) await exchange(username, true, "invalid");
  const code = await totpNow(secret);
  expect((await start(username, true, code)).status).toBe(429);
  const accepted = await exchange(person.email, true, code);
  expect(await h.db.prepare("SELECT user_id, authenticator FROM opaque_login_transcripts WHERE id = ?").bind(accepted.transcriptId).first())
    .toEqual({ user_id: person.id, authenticator: 1 });
}, 15_000);
