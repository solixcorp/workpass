import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { workpassClientId } from "../../src/auth/workpass";
import { sealLocationProofEnvelope } from "../../src/security/location-envelope";
import { createTestD1 } from "../test-d1";

/** While sign-ins are held to places, no change to a place or a rule shuts out the administrator who makes it. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Activity-7d9Kpw9zL2";
const SEOUL = { latitude: "37.5700", longitude: "126.9800", country: "KR", city: "Seoul" };
const BUSAN = { latitude: "35.1796", longitude: "129.0756", country: "KR", city: "Busan" };
const OFFICE_IP = { "cf-connecting-ip": "203.0.113.10" };
type Cf = Record<string, unknown>;

describe("location changes and the administrator who makes them", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "lockout-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();
  let adminId = "";
  let group = "";
  let dashboard = "";

  async function call(path: string, init: { method?: string; body?: unknown; cf?: Cf; headers?: Record<string, string> } = {}) {
    const headers: Record<string, string> = { ...init.headers, Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") };
    if (init.method) headers.Origin = ORIGIN;
    const binary = init.body instanceof Uint8Array ? init.body : undefined;
    if (init.body !== undefined) headers["Content-Type"] = binary ? "application/octet-stream" : "application/json";
    const request = new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, redirect: "manual", body: binary ?? (init.body === undefined ? undefined : JSON.stringify(init.body)) });
    if (init.cf) Object.defineProperty(request, "cf", { value: init.cf });
    const response = await mod.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
      if (pair.slice(i + 1)) jar.set(pair.slice(0, i), pair.slice(i + 1)); else jar.delete(pair.slice(0, i));
    }
    return response;
  }
  const json = async (response: Response) => (await response.json()) as any;
  const place = (name: string, over: Record<string, unknown> = {}) => ({ name, latitude: 37.57, longitude: 126.98, radiusM: 500, ...over });
  const busan = { latitude: 35.1796, longitude: 129.0756 };
  const add = async (body: Record<string, unknown>, cf: Cf = SEOUL): Promise<string> => (await json(await call("/api/admin/location/places", { method: "POST", body, cf }))).place.id;
  const edit = (id: string, body: Record<string, unknown>, cf: Cf = SEOUL, headers?: Record<string, string>) => call(`/api/admin/location/places/${id}`, { method: "PUT", body, cf, headers });
  const drop = (id: string, cf: Cf = SEOUL) => call(`/api/admin/location/places/${id}`, { method: "DELETE", cf });
  const groupRule = (placeIds: string[] | null, cf: Cf = SEOUL) => call(`/api/admin/location/groups/${group}`, { method: placeIds ? "PUT" : "DELETE", ...(placeIds ? { body: { placeIds } } : {}), cf });
  const appRule = (subject: string, placeIds: string[], mode: string, cf: Cf = SEOUL) => call(`/api/admin/location/apps/${encodeURIComponent(subject)}`, { method: "PUT", body: { placeIds, mode }, cf });
  const policy = (mode: string, over: Record<string, unknown> = {}, cf: Cf = SEOUL) =>
    call("/api/admin/location/policy", { method: "PUT", body: { mode, signal: "network", networkMarginKm: 0, maxAccuracyM: 1000, exemptGroups: [], ...over }, cf });
  /** What is stored, to see that a refused change left nothing behind. */
  const stored = async () => { const { places, groupRules, appRules } = await json(await call("/api/admin/location")); return JSON.stringify({ places, groupRules, appRules }); };
  async function refused(change: () => Promise<Response>, code: string) {
    const before = await stored();
    const response = await change();
    const body = await json(response);
    expect([response.status, body.code]).toEqual([409, code]);
    expect(body.error).toEndWith("요.");
    expect(await stored()).toBe(before);
  }

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    adminId = (await json(await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@lockout.test", name: "Admin", username: "lockadmin", password: PASSWORD },
    }))).user.id;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "lockadmin", password: PASSWORD } })).status).toBe(200);
    group = (await json(await call("/api/admin/directory-groups", { method: "POST", body: { name: "Admins", description: "" } }))).group.id;
    expect((await call(`/api/admin/directory-groups/${group}/members`, { method: "POST", body: { userId: adminId } })).status).toBe(201);
    dashboard = `oidc:${await workpassClientId(env)}`;
  });
  beforeEach(async () => {
    jar.delete("wp_location");
    for (const table of ["location_policy", "location_places", "location_proofs", "location_group_rules", "location_app_rules"]) await db.prepare(`DELETE FROM ${table}`).run();
  });

  test("the place that lets them in cannot be moved, turned off or deleted, another one can", async () => {
    const seoul = await add(place("Seoul"));
    const other = await add(place("Busan", busan));
    expect((await policy("enforce")).status).toBe(200);
    await refused(() => edit(seoul, place("Seoul", busan)), "outside");
    await refused(() => edit(seoul, place("Seoul", { enabled: false })), "outside");
    await refused(() => drop(seoul), "outside");
    expect((await edit(seoul, place("Seoul HQ", { radiusM: 900 }))).status).toBe(200);
    expect((await edit(other, place("Busan", { ...busan, enabled: false }))).status).toBe(200);
    expect((await drop(other)).status).toBe(200);
    // Once another place lets them in, the first may go.
    await add(place("Seoul 2"));
    expect((await drop(seoul)).status).toBe(200);
  });

  test("a radius cannot shrink away from them", async () => {
    const wide = await add(place("Wide", { latitude: 37.6, radiusM: 10_000 }));
    expect((await policy("enforce")).status).toBe(200);
    await refused(() => edit(wide, place("Wide", { latitude: 37.6, radiusM: 1000 })), "outside");
    expect((await edit(wide, place("Wide", { latitude: 37.6, radiusM: 5000 }))).status).toBe(200);
  });

  test("the company network they come from cannot be taken off", async () => {
    const office = place("Office", { ...busan, allowedCidrs: ["203.0.113.0/24"], allowedAsns: [64512] });
    const id = await add(office);
    expect((await call("/api/admin/location/policy", { method: "PUT", body: { mode: "enforce", signal: "network", networkMarginKm: 0, maxAccuracyM: 1000, exemptGroups: [] }, cf: SEOUL, headers: OFFICE_IP })).status).toBe(200);
    await refused(() => edit(id, { ...office, allowedCidrs: [] }, SEOUL, OFFICE_IP), "outside");
    expect((await edit(id, { ...office, allowedAsns: [] }, SEOUL, OFFICE_IP)).status).toBe(200);
    // In by the carrier's number instead: the address range may go.
    expect((await edit(id, office, SEOUL, OFFICE_IP)).status).toBe(200);
    expect((await edit(id, { ...office, allowedCidrs: [] }, { ...SEOUL, asn: 64512 }, OFFICE_IP)).status).toBe(200);
  });

  test("the last place that is on stays, even for an administrator who is exempt", async () => {
    const only = await add(place("Only"));
    await add(place("Closed", { enabled: false }));
    expect((await policy("enforce", { exemptGroups: [group] })).status).toBe(200);
    await refused(() => edit(only, place("Only", { enabled: false })), "no_places");
    await refused(() => drop(only), "no_places");
    // Exempt, so where it is does not matter to them.
    expect((await edit(only, place("Only", busan))).status).toBe(200);
    // Unless places are not in force.
    expect((await policy("observe")).status).toBe(200);
    expect((await drop(only)).status).toBe(200);
    expect((await json(await policy("enforce"))).code).toBe("no_places");
  });

  test("places changed at the same moment do not slip past each other", async () => {
    const ids = [await add(place("One")), await add(place("Two")), await add(place("Three")), await add(place("Four"))];
    expect((await policy("enforce")).status).toBe(200);
    const off = await Promise.all(ids.map((id, i) => edit(id, place(["One", "Two", "Three", "Four"][i]!, { enabled: false }))));
    expect(off.map((response) => response.status).sort()).toEqual([200, 200, 200, 409]);
    expect((await json(await call("/api/admin/location", { cf: SEOUL }))).self.allowed).toBe(true);
    const gone = await Promise.all(ids.map((id) => drop(id)));
    expect(gone.map((response) => response.status).sort()).toEqual([200, 200, 200, 409]);
  });

  test("a first place far away does not end 'no places, so anywhere' for them", async () => {
    await db.prepare("INSERT INTO location_policy (id, mode, signal, network_margin_km, max_accuracy_m, exempt_groups, updated_by, updated_at) VALUES (1, 'enforce', 'network', 0, 1000, '[]', ?, '2026-01-01')").bind(adminId).run();
    await refused(() => call("/api/admin/location/places", { method: "POST", body: place("Far", busan), cf: SEOUL }), "outside");
    const far = await add(place("Far", { ...busan, enabled: false }));
    await refused(() => edit(far, place("Far", busan)), "outside");
    await add(place("Near"));
    expect((await edit(far, place("Far", busan))).status).toBe(200);
  });

  test("a group rule cannot be changed or deleted from under them", async () => {
    const seoul = await add(place("Seoul"));
    const other = await add(place("Busan", busan));
    // In force for everybody: Busan only. The administrator's group: Seoul.
    expect((await groupRule([seoul])).status).toBe(200);
    expect((await policy("enforce")).status).toBe(200);
    await refused(() => groupRule([other]), "outside");
    expect((await groupRule([seoul, other])).status).toBe(200);
    // Without the rule everybody's places count, and Seoul is one of them.
    expect((await groupRule(null)).status).toBe(200);

    expect((await groupRule([seoul])).status).toBe(200);
    // Deleting the rule's only place deletes the rule, and Busan is what remains for them.
    await refused(() => drop(seoul), "outside");
    // A rule of a group they are not in is none of their business.
    const others = (await json(await call("/api/admin/directory-groups", { method: "POST", body: { name: "Others", description: "" } }))).group.id;
    expect((await call(`/api/admin/location/groups/${others}`, { method: "PUT", body: { placeIds: [other] }, cf: SEOUL })).status).toBe(200);
  });

  test("deleting a rule that is what lets them in is refused", async () => {
    // Two groups, one of which brings in Seoul; what remains without it is Busan.
    const seoul = await add(place("Seoul"));
    const other = await add(place("Busan", busan));
    const second = (await json(await call("/api/admin/directory-groups", { method: "POST", body: { name: "Second", description: "" } }))).group.id;
    expect((await call(`/api/admin/directory-groups/${second}/members`, { method: "POST", body: { userId: adminId } })).status).toBe(201);
    expect((await groupRule([seoul])).status).toBe(200);
    expect((await call(`/api/admin/location/groups/${second}`, { method: "PUT", body: { placeIds: [other] }, cf: SEOUL })).status).toBe(200);
    expect((await policy("enforce")).status).toBe(200);
    await refused(() => groupRule(null), "outside");
    await refused(() => groupRule([]), "outside");
    expect((await call(`/api/admin/location/groups/${second}`, { method: "DELETE", cf: SEOUL })).status).toBe(200);
    expect((await groupRule(null)).status).toBe(200);
  });

  test("somebody who is outside already can still put it right, and can always turn it off", async () => {
    const seoul = await add(place("Seoul"));
    const other = await add(place("Busan", busan));
    expect((await groupRule([seoul])).status).toBe(200);
    expect((await policy("enforce")).status).toBe(200);
    // Now in Busan, where the administrator's group may not sign in.
    expect((await json(await call("/api/admin/location", { cf: BUSAN }))).self.allowed).toBe(false);
    expect((await edit(other, place("Busan", { ...busan, radiusM: 700 }), BUSAN)).status).toBe(200);
    expect((await groupRule([other], BUSAN)).status).toBe(200);
    expect((await json(await call("/api/admin/location", { cf: BUSAN }))).self.allowed).toBe(true);
    // In again, so the guard holds again.
    await refused(() => groupRule([seoul], BUSAN), "outside");
    // From nowhere at all.
    const lost = { latitude: "0", longitude: "0" };
    expect((await drop(other, lost)).status).toBe(200);
    // The last place is no repair; turning the policy off is.
    await refused(() => drop(seoul, lost), "no_places");
    expect((await policy("off", {}, lost)).status).toBe(200);
    expect((await drop(seoul, lost)).status).toBe(200);
  });

  test("a shared position counts for the changed place only while it still holds it", async () => {
    const seoul = await add(place("Seoul"));
    await add(place("Busan", busan));
    // The position is about 220 m north of the centre.
    const { challengeId, publicKey } = await json(await call("/api/location/challenge", { method: "POST" }));
    const body = await sealLocationProofEnvelope({ challengeId, serverPublicKey: publicKey, origin: ORIGIN, latitude: 37.572, longitude: 126.98, accuracy: 20 });
    // Only the browser's position is asked for from here on; the network says nothing.
    const change = (over: Record<string, unknown>) => call(`/api/admin/location/places/${seoul}`, { method: "PUT", body: place("Seoul", over) });
    await db.prepare("INSERT INTO location_policy (id, mode, signal, network_margin_km, max_accuracy_m, exempt_groups, updated_by, updated_at) VALUES (1, 'observe', 'browser', 0, 1000, '[]', ?, '2026-01-01')").bind(adminId).run();
    expect(await json(await call("/api/location/proof", { method: "POST", body }))).toEqual({ ok: true });
    expect((await call("/api/admin/location/policy", { method: "PUT", body: { mode: "enforce", signal: "browser", networkMarginKm: 0, maxAccuracyM: 1000, exemptGroups: [] } })).status).toBe(200);

    // Neither always refused …
    expect((await change({ name: "Seoul HQ" })).status).toBe(200);
    expect((await change({ radiusM: 300 })).status).toBe(200);
    expect((await change({ latitude: 37.5701, radiusM: 300 })).status).toBe(200);
    // … nor a way around: too small, too far, off, gone.
    await refused(() => change({ latitude: 37.5701, radiusM: 100 }), "needs_browser");
    await refused(() => change({ latitude: 37.58, radiusM: 500 }), "needs_browser");
    await refused(() => change({ ...busan }), "needs_browser");
    await refused(() => change({ enabled: false }), "needs_browser");
    await refused(() => call(`/api/admin/location/places/${seoul}`, { method: "DELETE" }), "needs_browser");
  });

  test("the console's own sign-in answers to the dashboard's app rule, whatever the policy says", async () => {
    const seoul = await add(place("Seoul"));
    const other = await add(place("Busan", busan));
    const signIn = async (cf: Cf) => {
      const start = await call("/auth/login", { cf });
      const authorize = new URL(start.headers.get("location")!);
      return (await call(`${authorize.pathname}${authorize.search}`, { cf })).headers.get("location")!;
    };
    expect((await json(await call("/api/admin/location"))).applications.map((app: any) => app.subject)).toContain(dashboard);
    // The policy itself is off all along, so turning it off is not what is advised.
    expect((await json(await appRule(dashboard, [other], "enforce"))).error).not.toContain("로그인 제한을 끈");
    await refused(() => appRule(dashboard, [other], "enforce"), "needs_browser");
    expect((await appRule(dashboard, [other], "observe")).status).toBe(200);
    expect(await signIn(SEOUL)).toContain("/enduser/callback");
    await refused(() => appRule(dashboard, [other], "enforce"), "needs_browser");
    expect((await appRule(dashboard, [seoul], "enforce")).status).toBe(200);
    // This is what the guard is for.
    expect(await signIn(SEOUL)).toContain("/enduser/callback");
    expect(await signIn(BUSAN)).not.toContain("/enduser/callback");

    await refused(() => edit(seoul, place("Seoul", { enabled: false })), "outside");
    await refused(() => edit(seoul, place("Seoul", busan)), "needs_browser");
    // Deleting the rule's only place deletes the rule, which lets everybody in.
    expect((await drop(seoul)).status).toBe(200);
    expect((await json(await call("/api/admin/location"))).appRules).toEqual([]);

    // Outside already: the rule can be put right or taken away.
    expect((await appRule(dashboard, [other], "enforce", BUSAN)).status).toBe(200);
    expect((await edit(other, place("Busan", { ...busan, radiusM: 900 }))).status).toBe(200);
    expect((await call(`/api/admin/location/apps/${encodeURIComponent(dashboard)}`, { method: "DELETE", cf: SEOUL })).status).toBe(200);
  });

  test("another app's rule is not guarded, it cannot keep anybody out of the console", async () => {
    await add(place("Seoul"));
    const other = await add(place("Busan", busan));
    expect((await policy("enforce")).status).toBe(200);
    const { client } = await json(await call("/api/admin/oidc-clients", { method: "POST", body: { name: "Wiki", applicationType: "web", redirectUris: ["https://wiki.example.test/callback"] } }));
    await db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES ('wiki', 'wiki', 'Wiki', 'oidc', ?, 1, ?, '2026-01-01', '2026-01-01')").bind(client.clientId, adminId).run();
    expect((await appRule(`oidc:${client.clientId}`, [other], "enforce")).status).toBe(200);
    expect((await edit(other, place("Busan", { ...busan, enabled: false }))).status).toBe(200);
  });

  test("while places are not in force, everything may change", async () => {
    const only = await add(place("Only"));
    for (const mode of ["off", "observe"]) {
      expect((await policy(mode)).status).toBe(200);
      expect((await edit(only, place("Only", { ...busan, enabled: false }))).status).toBe(200);
      expect((await groupRule([only])).status).toBe(200);
    }
    expect((await drop(only)).status).toBe(200);
    const missing = await drop(only);
    expect([missing.status, (await json(missing)).error]).toEqual([404, "장소를 찾을 수 없어요. 이미 삭제된 장소일 수 있어요."]);
  });
});
