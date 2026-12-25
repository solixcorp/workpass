/**
 * What the administrator's lists answer beyond ids: the name of what an audit
 * event was about (also after it is gone), the requester's name on access
 * requests, member counts, and the people without a password.
 */

import { beforeAll, describe, expect, test } from "bun:test";
import { resolveAuditResources } from "../../src/audit/targets";
import { insertAuditEvent, verifyAuditEventChain } from "../../src/audit/store";
import { createRequestBinding, createRequestRule, createAccessRequest } from "../../src/access/requests";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";

type App = Awaited<ReturnType<typeof startApp>>;
let app: App;
let admin = "";
const cookies: Record<string, string> = {};
const ids: Record<string, string> = {};

const cookie = () => [...app.jar].map(([key, value]) => `${key}=${value}`).join("; ");
/** A request as one of the signed-in people. */
const as = (who: string, path: string, body?: unknown, method?: string) =>
  app.call(path, body, { Cookie: cookies[who]!, Origin: ORIGIN }, method);
async function ok<T = any>(who: string, path: string, body?: unknown, method?: string): Promise<T> {
  const response = await as(who, path, body, method);
  expect({ path, status: response.status < 300 }).toEqual({ path, status: true });
  return await response.json() as T;
}
const events = async (who = "admin") => (await ok<{ events: any[] }>(who, "/api/admin/audit-events?limit=100")).events;
/** The newest event of a type, as the list answers it. */
const latest = async (type: string, who = "admin") => (await events(who)).find((event) => event.event_type === type);

beforeAll(async () => {
  app = await startApp();
  admin = cookie();
  cookies.admin = admin;
  for (const who of ["auditor", "helpdesk", "app_admin", "reviewer", "requester", "bystander"]) {
    const created = await ok<{ user: { id: string } }>("admin", "/api/auth/admin/create-user", { name: `Kim ${who}`, email: `${who}@lists.test`, password: PASSWORD });
    ids[who] = created.user.id;
  }
  for (const role of ["auditor", "helpdesk", "app_admin"]) await ok("admin", `/api/admin/admin-roles/${ids[role]}`, { roles: [role] }, "PUT");
  for (const who of Object.keys(ids)) {
    app.jar.clear();
    expect((await app.call("/api/auth/sign-in/email", { email: `${who}@lists.test`, password: PASSWORD })).status).toBe(200);
    cookies[who] = cookie();
  }
  app.jar.clear();
});

describe("what an audit event was about", () => {
  test("a group is named while it exists and after it is deleted, and the chain still verifies", async () => {
    const { group } = await ok<{ group: { id: string } }>("admin", "/api/admin/directory-groups", { name: "Sales", description: "" });
    expect((await latest("directory.group.create")).resource).toEqual({ kind: "group", id: group.id, name: "Sales" });
    await ok("admin", `/api/admin/directory-groups/${group.id}/members`, { userId: ids.requester });
    const added = await latest("directory.member.add");
    expect(added.resource).toEqual({ kind: "group", id: group.id, name: "Sales" });
    expect(added.target).toMatchObject({ name: "Kim requester" });
    await ok("admin", `/api/admin/directory-groups/${group.id}`, undefined, "DELETE");
    const deleted = await latest("directory.group.delete");
    expect(deleted.resource).toEqual({ kind: "group", id: group.id, name: "Sales" });
    // Only the display name is recorded, beside what every event already carries.
    expect(JSON.parse(deleted.event_context).targetName).toBe("Sales");
    expect(Object.keys(JSON.parse(deleted.event_context)).filter((key) => !["geo", "device", "traceId", "origin", "client"].includes(key))).toEqual(["targetName"]);
    // Who was put in it stays readable too.
    expect((await latest("directory.member.add")).resource).toEqual({ kind: "group", id: group.id, name: "Sales" });
    expect((await verifyAuditEventChain(app.env)).verified).toBe(true);
  });

  test("an app, an organization, a place and a policy keep their names when deleted", async () => {
    await ok("admin", "/api/admin/applications", { slug: "wiki", name: "Company Wiki", protocol: "bookmark", launchUrl: "https://wiki.example.com" });
    await ok("admin", "/api/admin/applications/wiki", undefined, "DELETE");
    expect((await latest("app.delete")).resource).toEqual({ kind: "app", id: "wiki", name: "Company Wiki" });

    const { account } = await ok<{ account: { id: string } }>("admin", "/api/admin/accounts", { name: "acme", displayName: "Acme Korea" });
    expect((await latest("account.create")).resource).toEqual({ kind: "organization", id: account.id, name: "Acme Korea" });
    await ok("admin", `/api/admin/accounts/${account.id}`, undefined, "DELETE");
    expect((await latest("account.delete")).resource).toEqual({ kind: "organization", id: account.id, name: "Acme Korea" });

    const { place } = await ok<{ place: { id: string } }>("admin", "/api/admin/location/places", { name: "Seoul office", latitude: 37.5, longitude: 127, radiusM: 500 });
    expect((await latest("location.place.create")).resource).toMatchObject({ kind: "place", name: "Seoul office" });
    await ok("admin", `/api/admin/location/places/${place.id}`, undefined, "DELETE");
    expect((await latest("location.place.delete")).resource).toEqual({ kind: "place", id: place.id, name: "Seoul office" });

    const { policy } = await ok<{ policy: { id: string } }>("admin", "/api/admin/policies", { name: "block-lists", type: "expression", config: { expression: "return true;" } });
    expect((await latest("policy.create")).resource).toEqual({ kind: "policy", id: null, name: "block-lists" });
    await ok("admin", `/api/admin/policies/${policy.id}`, undefined, "DELETE");
    expect((await latest("policy.delete")).resource).toEqual({ kind: "policy", id: policy.id, name: "block-lists" });
    expect((await verifyAuditEventChain(app.env)).verified).toBe(true);
  });

  test("an old event without a name says the kind and the id; a person's event names nothing else", async () => {
    await insertAuditEvent(app.env, { id: "old-delete", actor_user_id: app.adminId, target_user_id: "0d9c6f4e-1111-2222-3333-444455556666", event_type: "directory.group.delete", outcome: "success", request_path: "/api/admin/directory-groups/0d9c6f4e-1111-2222-3333-444455556666" });
    await insertAuditEvent(app.env, { id: "person-only", actor_user_id: app.adminId, target_user_id: ids.requester!, event_type: "identity.user.create", outcome: "success", request_path: "/api/admin/users" });
    const all = await events();
    expect(all.find((event) => event.id === "old-delete").resource).toEqual({ kind: "group", id: "0d9c6f4e-1111-2222-3333-444455556666", name: null });
    expect(all.find((event) => event.id === "person-only").resource).toBeNull();
  });

  test("names are looked up once per table, however many events there are", async () => {
    const statements: string[] = [];
    const env = { ...app.env, DB: { prepare: (sql: string) => { statements.push(sql); return app.env.DB.prepare(sql); } } } as typeof app.env;
    const many = Array.from({ length: 300 }, (_, index) => ({
      id: `e${index}`, event_type: index % 2 ? "directory.group.create" : "app.update",
      target_user_id: `thing-${index}`, request_path: "/", event_context: null,
    }));
    expect((await resolveAuditResources(env, many)).size).toBe(300);
    expect(statements).toHaveLength(2);
  });

  test("an auditor reads the same names as an administrator", async () => {
    const view = async (who: string) => (await events(who))
      .filter((event) => event.resource && !event.event_type.startsWith("authentication."))
      .map((event) => [event.id, event.resource]);
    const seen = await view("admin");
    expect(seen.length).toBeGreaterThan(5);
    expect(await view("auditor")).toEqual(seen);
  });

  test("the overview's recent changes carry the name, but only of what the reader may list", async () => {
    await ok("admin", "/api/admin/applications", { slug: "pay", name: "Pay App", protocol: "bookmark", launchUrl: "https://pay.example.com" });
    const changes = async (who: string) => (await ok<{ changes: any[] }>(who, "/api/admin/overview")).changes;
    const created = async (who: string) => (await changes(who)).find((change) => change.type === "app.create" && change.resource?.id !== "wiki");
    expect((await created("admin")).resource).toEqual({ kind: "app", id: "pay", name: "Pay App" });
    expect((await created("auditor")).resource).toEqual({ kind: "app", id: "pay", name: "Pay App" });
    expect((await created("app_admin")).resource).toEqual({ kind: "app", id: "pay", name: "Pay App" });
    // The support role lists no applications, so it gets no app name here either.
    expect((await changes("helpdesk")).filter((change) => change.resource?.kind === "app")).toEqual([]);
  });
});

describe("requester names", () => {
  test("the administrator's list and the eligible reviewer's queue name the requester, nobody else's does", async () => {
    await ok("admin", "/api/admin/applications", { slug: "crm", name: "CRM", protocol: "bookmark", launchUrl: "https://crm.example.com" });
    const rule = await createRequestRule(app.env, { name: "crm", minReviewers: 1, reviewerUsers: [ids.reviewer!] }, app.adminId);
    await createRequestBinding(app.env, { subject: "app:crm", ruleId: rule.id }, app.adminId);
    await createAccessRequest(app.env, { userId: ids.requester!, subject: "app:crm", justification: "need it for work" });

    const { requests } = await ok<{ requests: any[] }>("admin", "/api/admin/access-requests");
    expect(requests[0]).toMatchObject({ userId: ids.requester, userName: "Kim requester", userEmail: "requester@lists.test", subject: "app:crm" });
    const queue = await ok<{ pending: any[] }>("reviewer", "/api/access-requests/reviews");
    expect(queue.pending).toHaveLength(1);
    expect(queue.pending[0]).toMatchObject({ userId: ids.requester, userName: "Kim requester", userEmail: "requester@lists.test", displayName: "CRM" });

    for (const who of ["bystander", "requester"]) {
      expect((await ok<{ pending: any[] }>(who, "/api/access-requests/reviews")).pending).toEqual([]);
    }
    // One's own requests carry no requester fields: they are answered as before.
    const mine = await (await as("requester", "/api/access-requests")).text();
    expect(mine).not.toContain("userEmail");
  });
});

describe("member counts", () => {
  test("groups and organizations are counted in their lists", async () => {
    const { group } = await ok<{ group: { id: string } }>("admin", "/api/admin/directory-groups", { name: "Ops", description: "" });
    await ok("admin", "/api/admin/directory-groups", { name: "Empty", description: "" });
    for (const who of ["requester", "reviewer"]) await ok("admin", `/api/admin/directory-groups/${group.id}/members`, { userId: ids[who] });
    const { groups } = await ok<{ groups: any[] }>("auditor", "/api/admin/directory-groups");
    expect(Object.fromEntries(groups.map((entry) => [entry.name, entry.memberCount]))).toEqual({ Ops: 2, Empty: 0 });

    const { account } = await ok<{ account: { id: string } }>("admin", "/api/admin/accounts", { name: "globex" });
    await ok("admin", `/api/admin/accounts/${account.id}/members`, { userId: ids.requester, role: "member" });
    const { accounts } = await ok<{ accounts: any[] }>("admin", "/api/admin/accounts");
    expect(accounts.map((entry) => [entry.name, entry.memberCount])).toEqual([["globex", 2]]);
  });
});

describe("people without a password", () => {
  test("the list holds exactly the people the overview counts, for the full administrator only", async () => {
    const overview = await ok<{ tasks: any[] }>("admin", "/api/admin/overview");
    const task = overview.tasks.find((entry) => entry.id === "passwords");
    expect(task).toMatchObject({ to: "/admin/users", search: { filter: "no-password" } });
    const list = await ok<{ users: any[]; total: number }>("admin", "/api/admin/users-without-password?limit=100");
    expect(list.total).toBe(task.count);
    expect(list.users).toHaveLength(task.count);
    expect(list.users.every((user) => user.id && user.email && user.createdAt && user.banned === false)).toBe(true);
    // Never more about a person than the account list itself shows.
    expect(Object.keys(list.users[0]).sort()).toEqual(["banned", "createdAt", "email", "id", "image", "name", "role"]);

    const searched = await ok<{ users: any[]; total: number }>("admin", "/api/admin/users-without-password?q=bystander");
    expect([searched.total, searched.users[0]?.name]).toEqual([1, "Kim bystander"]);
    expect((await ok<{ total: number }>("admin", "/api/admin/users-without-password?q=%25")).total).toBe(0);
    const second = await ok<{ users: any[] }>("admin", "/api/admin/users-without-password?limit=1&offset=1");
    expect(second.users.map((user) => user.id)).toEqual([list.users[1].id]);
    expect((await as("admin", "/api/admin/users-without-password?limit=1000")).status).toBe(400);

    for (const who of ["auditor", "helpdesk", "app_admin", "bystander"]) {
      expect([who, (await as(who, "/api/admin/users-without-password")).status]).toEqual([who, 403]);
    }
    await ok("admin", "/api/auth/admin/ban-user", { userId: ids.bystander });
    expect((await ok<{ total: number }>("admin", "/api/admin/users-without-password?q=bystander")).total).toBe(0);
  });
});
