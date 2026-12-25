import { beforeAll, describe, expect, test } from "bun:test";
import { createAccount, createAccountInvitation, markAccountInvitationDelivered, redeemAccountInvitation, rememberAccountInvitationRecipient } from "../../src/accounts/store";
import { issueActivationLink } from "../../src/security/account-activation";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { createSignOutLink } from "../../src/security/sign-out-link";
import { harness, PASSWORD } from "../security/hardening-harness";
import { enrollUnder, reverify as opaqueReverify, signIn as opaqueSignIn } from "../security/opaque-client";

const oldEmail = "old-address@company.test";
const newEmail = "new-address@company.test";
const takenEmail = "used@company.test";
const key = btoa(String.fromCharCode(...new Uint8Array(32).fill(5)));

describe("changing sign-in identifiers", () => {
  const h = harness({ OPAQUE_MASTER_KEY: key, MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@company.test" });
  const mail: Array<{ to: string; subject: string; text: string }> = [];
  Object.assign(h.env, { EMAIL: { async send(message: typeof mail[number]) { mail.push(message); return { messageId: "mail" }; } } });
  const member = h.browser();
  let userId = "";
  const send = (email: string) => member.call("/api/me/email/send-code", { method: "POST", body: { email } });
  const verify = (code: string) => member.call("/api/me/email/verify", { method: "POST", body: { code } });
  const rename = (username: string) => member.call("/api/me/username", { method: "PUT", body: { username } });
  const set = (field: string, value: string) => h.admin.call(`/api/admin/settings/profile.self_edit_${field}`, { method: "PUT", body: { value } });
  const waitOutCooldown = () => h.db.prepare("UPDATE profile_email_changes SET sent_at = '2000-01-01T00:00:00.000Z'").run();
  const mailedCode = () => /\b\d{6}\b/.exec(mail.at(-1)!.text)![0];

  /** The browser's sign-in, which also gives the account's other names their records. */
  async function signIn(identifier: string, password = PASSWORD, browser = h.browser()) {
    const result = await opaqueSignIn(browser, identifier, password);
    expect(result.start.status).toBe(200);
    expect(result.body!.credentialIdentifier).toBe(identifier.toLowerCase());
    expect(result.body!.loginHint).toHaveLength(1406);
    if (identifier !== oldEmail) expect(JSON.stringify(result.body)).not.toContain(oldEmail);
    return result.finish;
  }

  async function reverify() {
    expect((await opaqueReverify(member)).status).toBe(200);
  }

  /** A new address or login name is registered with the password before it is taken. */
  async function proved(request: () => Promise<Response>) {
    const first = await request();
    if (first.status !== 403 || (await first.clone().json() as { code?: string }).code !== "verification_required") return first;
    await reverify();
    return request();
  }

  beforeAll(async () => {
    await h.setup("profileowner");
    const create = (email: string, username: string) => h.admin.call("/api/auth/admin/create-user", {
      method: "POST", body: { email, name: "Member", password: PASSWORD, data: { username } },
    });
    const created = await create(oldEmail, "oldlogin");
    expect(created.status).toBe(200);
    userId = ((await created.json()) as { user: { id: string } }).user.id;
    expect((await create(takenEmail, "usedname")).status).toBe(200);
    await enrollUnder(h.env, userId, oldEmail);
    expect((await signIn(oldEmail, PASSWORD, member))?.status).toBe(200);
    mail.length = 0;
  });

  test("defaults close both fields and the open routes require a password without MFA", async () => {
    expect(await (await member.call("/api/me/profile")).json()).toMatchObject({ editable: { email: false, username: false } });
    for (const request of [await send(newEmail), await rename("newlogin")]) {
      expect(request.status).toBe(403);
      expect(await request.json()).toMatchObject({ reason: "field_locked" });
    }
    for (const path of ["/api/auth/update-user", "/api/auth/change-email", "/api/auth/send-verification-email"]) {
      expect((await member.call(path, { method: "POST", body: { newEmail, username: "newlogin" } })).status).toBe(404);
    }
    expect((await set("email", "on")).status).toBe(200);
    expect((await set("username", "on")).status).toBe(200);
    expect(await (await member.call("/api/me/profile")).json()).toMatchObject({ editable: { email: true, username: true } });
    for (const request of [await send(newEmail), await rename("newlogin")]) {
      expect(request.status).toBe(403);
      expect(await request.json()).toMatchObject({ code: "verification_required" });
    }
    expect(mail).toHaveLength(0);
    await reverify();
  });

  test("an email is available or taken only after proof, and domain, expiry and locks are rechecked", async () => {
    await h.db.prepare(`INSERT INTO self_service_registration_config (id, allowed_email_domains, updated_by, updated_at)
      VALUES (1, '["company.test"]', 'test', 'now')`).run();
    expect(await (await send("outside@example.net")).json()).toMatchObject({ reason: "domain_not_allowed" });
    // Every address, taken or not, is first registered with the password again.
    expect(await (await send(takenEmail)).json()).toMatchObject({ code: "verification_required" });
    expect(mail).toHaveLength(0);
    const requested = await proved(() => send(takenEmail));
    expect(requested.status).toBe(200);
    expect(await requested.json()).toEqual({ sent: true, expiresInSeconds: 600 });
    expect(mail.at(-1)?.to).toBe(takenEmail);
    const code = mailedCode();
    expect(await (await verify(code === "000000" ? "000001" : "000000")).json()).toMatchObject({ reason: "wrong", attemptsLeft: 4 });
    expect(await (await verify(code)).json()).toMatchObject({ reason: "email_conflict" });
    expect(await (await verify(code)).json()).toMatchObject({ reason: "no_code" });
    await waitOutCooldown();
    expect((await proved(() => send(newEmail))).status).toBe(200);
    await h.db.prepare("UPDATE profile_email_changes SET expires_at = '2000-01-01T00:00:00.000Z'").run();
    expect(await (await verify(mailedCode())).json()).toMatchObject({ reason: "expired" });
    await h.db.prepare("UPDATE app_settings SET value = 'off' WHERE key = 'profile.self_edit_email'").run();
    expect(await (await verify(mailedCode())).json()).toMatchObject({ reason: "field_locked" });
    await set("email", "on");
  });

  test("only one parallel confirmation commits, alerts the old address, and keeps the password", async () => {
    const link = await issueActivationLink({ env: h.env, userId, actorUserId: h.adminId(), deliveredTo: oldEmail });
    const account = await createAccount(h.env, { name: "Profile test", description: "", creatorUserId: h.adminId() });
    const invitation = await createAccountInvitation(h.env, { accountId: account!.id, role: "member", ttlDays: 1, createdBy: h.adminId(), deliverTo: oldEmail });
    expect(await rememberAccountInvitationRecipient(h.env, invitation.token, "forwarded@company.test")).toBe(true);
    expect(await markAccountInvitationDelivered(h.env, invitation.token, "forwarded@company.test")).toBe(true);
    const signOut = await createSignOutLink(h.env, userId, { email: oldEmail, phone: null });
    expect(signOut).toBeString();
    const now = new Date().toISOString();
    const expires = new Date(Date.now() + 60_000).toISOString();
    await h.db.prepare(`INSERT INTO verification (id, identifier, value, expiresAt, createdAt, updatedAt)
      VALUES ('old-reset', 'reset-password:previous-address', ?, ?, ?, ?)`).bind(userId, expires, now, now).run();
    await h.db.prepare(`INSERT INTO login_codes (id, user_id, channel, code_hash, expires_at)
      VALUES ('old-login-code', ?, 'email', 'hash', ?)`).bind(userId, expires).run();
    expect((await h.browser().call("/api/activation/inspect", { method: "POST", body: { token: link.token } })).status).toBe(200);
    await waitOutCooldown();
    expect((await send(newEmail)).status).toBe(200);
    const code = mailedCode();
    expect((await Promise.all([verify(code), verify(code)])).map((result) => result.status).sort()).toEqual([200, 400]);
    expect(await h.db.prepare('SELECT email, emailVerified FROM "user" WHERE id = ?').bind(userId).first()).toEqual({ email: newEmail, emailVerified: 1 });
    expect((await h.browser().call("/api/activation/inspect", { method: "POST", body: { token: link.token } })).status).toBe(404);
    expect(await h.db.prepare("SELECT id FROM verification WHERE id = 'old-reset'").first()).toBeNull();
    expect(await h.db.prepare("SELECT id FROM login_codes WHERE id = 'old-login-code'").first()).toBeNull();
    expect(await h.db.prepare("SELECT 1 FROM sign_out_links WHERE user_id = ?").bind(userId).first()).toBeNull();
    expect(await createSignOutLink(h.env, userId, { email: oldEmail, phone: null })).toBeNull();
    expect(await markAccountInvitationDelivered(h.env, invitation.token, oldEmail)).toBe(false);
    expect(await redeemAccountInvitation(h.env, invitation.token, userId)).toEqual({ reason: "invalid_token" });
    const notices = mail.filter(({ to }) => to === oldEmail);
    expect(notices).toHaveLength(1);
    expect(notices[0]?.text).toContain("n***@c***");
    expect(notices[0]?.text).not.toContain(newEmail);
    expect((await signIn(newEmail))?.status).toBe(200);
    expect(await signIn(oldEmail)).toBeNull();
    expect(await signIn(newEmail, "unused-password")).toBeNull();
    expect(await signIn("unknown@company.test")).toBeNull();
  });

  test("login names are case-insensitive, mailbox-safe and require a fresh proof", async () => {
    expect(await (await rename("newlogin")).json()).toMatchObject({ reason: "verification_required" });
    await reverify();
    for (const username of ["admin", "with space", "foo@company.test", takenEmail]) {
      expect(await (await rename(username)).json()).toMatchObject({ reason: "invalid_username" });
    }
    expect(await (await rename("USEDNAME")).json()).toMatchObject({ reason: "username_conflict" });
    expect(await (await proved(() => rename(" New.Login "))).json()).toEqual({ saved: true, username: "new.login" });
    expect((await signIn("New.Login"))?.status).toBe(200);
    expect((await signIn(newEmail))?.status).toBe(200);
    expect(await signIn("oldlogin")).toBeNull();
    expect(mail.at(-1)).toMatchObject({ to: newEmail, subject: "로그인 이름이 변경됐어요" });
  });

  test("full administrators may change closed fields and mail the previous address", async () => {
    await set("email", "off");
    await set("username", "off");
    const adminEmail = "assigned@company.test";
    const save = (body: object) => h.admin.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body });
    expect(await (await save({ email: takenEmail, name: "Should not save", fields: { title: "Should not save" } })).json()).toMatchObject({ reason: "email_conflict" });
    expect(await (await member.call("/api/me/profile")).json()).toMatchObject({ name: "Member", fields: { title: null } });
    const result = await save({ email: adminEmail, username: "assigned-login", fields: { title: "Updated" } });
    expect(result.status).toBe(200);
    expect(await h.db.prepare("SELECT email, source FROM unconfirmed_email_changes WHERE user_id = ?").bind(userId).first()).toEqual({ email: adminEmail, source: "admin" });
    expect(await (await member.call("/api/me/profile")).json()).toMatchObject({ fields: { title: "Updated" } });
    expect(mail.at(-1)).toMatchObject({ to: newEmail, subject: "이메일과 로그인 이름이 변경됐어요" });
    // No current name has a record: the address answers under the old one until this sign-in gives both theirs.
    expect((await signIn(adminEmail))?.status).toBe(200);
    expect((await signIn("assigned-login"))?.status).toBe(200);
    expect((await member.call(`/api/admin/users/${h.adminId()}/profile`, { method: "PUT", body: { email: "denied@company.test" } })).status).toBe(403);
    const helpdesk = h.browser();
    expect((await helpdesk.signIn("usedname")).status).toBe(200);
    const promoted = await h.db.prepare('UPDATE "user" SET role = ? WHERE lower(email) = ? RETURNING id').bind("helpdesk", takenEmail).first<{ id: string }>();
    expect(await recordSessionMfaProof(h.env, helpdesk.token(), promoted!.id, "totp")).toBe(true);
    expect((await helpdesk.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body: { username: "no-access" } })).status).toBe(403);
  });
});
