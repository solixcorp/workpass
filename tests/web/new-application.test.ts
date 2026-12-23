import { describe, expect, test } from "bun:test";
import { validateClientInput } from "../../src/applications/oidc-clients";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import { detailProblems, launchUrlProblem, nameProblem, slugProblem } from "../../web/src/lib/application-form";
import { appCapabilities, canHoldRules, gateSubject, samlProblems, samlDraftFromProvider, type ClientType, type Method } from "../../web/src/lib/integrations";
import { applicationProblems, createApplication, CreateFailure, emptyApplication, type NewApplication } from "../../web/src/lib/new-application";
import { clientUriProblem, defaultOidcDraft, grantOptions, oidcBody, oidcProblems, retypeOidcDraft } from "../../web/src/lib/oidc-client";

const PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

function filled(method: Method, type: ClientType, next: Partial<NewApplication> = {}): NewApplication {
  const draft = { ...emptyApplication(type), name: " Wiki ", slug: "wiki" };
  if (method === "oidc") draft.oidc = { ...draft.oidc, redirectUris: ["https://app.example.com/callback", " "] };
  if (method === "api") draft.oidc = { ...draft.oidc, scopes: ["orders:read"] };
  if (method === "saml") draft.saml = { ...draft.saml, entityId: "https://sp.example.com", acsUrl: "https://sp.example.com/acs", certificate: PEM };
  if (method === "wsfed") draft.wsfed = { realm: "urn:corp:app", replyUrl: "https://app.example.com/wsfed" };
  if (method === "swa") draft.swaAddress = "https://legacy.example.com/login";
  if (method === "bookmark") draft.launchUrl = "https://wiki.example.com/";
  return { ...draft, ...next };
}

const PROVIDERS: Partial<Record<Method, { path: string; answer: Record<string, unknown>; binding: string; id: string }>> = {
  oidc: { path: "/api/admin/oidc-clients", answer: { client: { clientId: "c1" }, clientSecret: "s1" }, binding: "c1", id: "c1" },
  api: { path: "/api/admin/oidc-clients", answer: { client: { clientId: "c1" }, clientSecret: "s1" }, binding: "c1", id: "c1" },
  saml: { path: "/api/admin/saml-service-providers", answer: { provider: { id: "p1", entityId: "https://sp.example.com" } }, binding: "https://sp.example.com", id: "p1" },
  wsfed: { path: "/api/admin/wsfed-relying-parties", answer: { party: { id: "p1", realm: "urn:corp:app" } }, binding: "urn:corp:app", id: "p1" },
  swa: { path: "/api/admin/swa-applications", answer: { application: { id: "p1", origin: "https://legacy.example.com" } }, binding: "https://legacy.example.com", id: "p1" },
};

/** A server that answers as told and keeps what it was asked. */
function server(method: Method, refuse: Record<string, unknown> = {}) {
  const asked: string[] = [];
  const bodies: Record<string, Record<string, unknown>> = {};
  const call = async (path: string, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${path}`;
    asked.push(key);
    if (init?.body) bodies[key] = JSON.parse(String(init.body)) as Record<string, unknown>;
    if (key in refuse) {
      const answer = refuse[key];
      if (answer instanceof Error) throw answer;
      return answer;
    }
    return path === PROVIDERS[method]?.path ? PROVIDERS[method]!.answer : {};
  };
  return { asked, bodies, call: call as <T>(path: string, init?: RequestInit) => Promise<T> };
}

const APP = "/api/admin/applications/wiki";
const OLD_RULES = "DELETE /api/admin/app-access-policies/app%3Awiki";
const failed = (work: Promise<unknown>) => work.then(() => { throw new Error("made"); }, (error: unknown) => { if (error instanceof CreateFailure) return error; throw error; });

describe("making an app", () => {
  test("each method registers its connection, makes the app on it and turns it on last", async () => {
    for (const method of ["oidc", "saml", "wsfed", "swa", "api"] as const) {
      const type = method === "api" ? "service" : "web";
      const { asked, bodies, call } = server(method);
      const provider = PROVIDERS[method]!;
      const app = await createApplication(method, type, filled(method, type), { mayClearRules: true, call });
      expect(asked).toEqual([`POST ${provider.path}`, "POST /api/admin/applications", OLD_RULES, `POST ${APP}/enable`]);
      expect(bodies["POST /api/admin/applications"]).toMatchObject({ slug: "wiki", name: "Wiki", protocol: method === "api" ? "oidc" : method, binding: provider.binding, hideFromDashboard: method === "api" });
      expect(app).toMatchObject({ enabled: true, clientId: type === "service" || method === "oidc" ? "c1" : null });
    }
    const { asked, bodies, call } = server("bookmark");
    await createApplication("bookmark", "web", filled("bookmark", "web"), { mayClearRules: true, call });
    expect(asked).toEqual(["POST /api/admin/applications", OLD_RULES, `POST ${APP}/enable`]);
    expect(bodies["POST /api/admin/applications"]).toMatchObject({ protocol: "bookmark", launchUrl: "https://wiki.example.com/" });
  });

  test("groups are set before the app is on, and 'later' leaves it off", async () => {
    const first = server("oidc");
    await createApplication("oidc", "web", filled("oidc", "web", { choice: "groups", groups: ["g1"] }), { mayClearRules: true, call: first.call });
    expect(first.asked.slice(2)).toEqual([OLD_RULES, `PUT ${APP}/assignment`, `POST ${APP}/enable`]);
    expect(first.bodies[`PUT ${APP}/assignment`]).toEqual({ mode: "groups", groups: ["g1"] });
    const later = server("oidc");
    expect((await createApplication("oidc", "web", filled("oidc", "web", { choice: "later" }), { mayClearRules: true, call: later.call })).enabled).toBe(false);
    expect(later.asked).not.toContain(`POST ${APP}/enable`);
  });

  test("a failure takes back what was made before it", async () => {
    const taken = server("saml", { "POST /api/admin/applications": new ApiError(409, "Application already exists", null) });
    expect(await failed(createApplication("saml", "web", filled("saml", "web"), { mayClearRules: true, call: taken.call }))).toMatchObject({ field: "slug" });
    expect(taken.asked.at(-1)).toBe("DELETE /api/admin/saml-service-providers/p1");

    const half = server("oidc", { [`POST ${APP}/enable`]: new ApiError(500, "x", null) });
    await failed(createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: true, call: half.call }));
    expect(half.asked.at(-1)).toBe(`DELETE ${APP}`);

    const stuck = server("oidc", { [`POST ${APP}/enable`]: new ApiError(500, "x", null), [`DELETE ${APP}`]: new ApiError(500, "x", null) });
    expect((await failed(createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: true, call: stuck.call }))).message).toContain("남았을 수 있어요");
  });

  test("rules left by a deleted app with the same identifier are gone before anyone gets in", async () => {
    const none = server("oidc", { [OLD_RULES]: new ApiError(404, "Policy not found", null) });
    expect((await createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: true, call: none.call })).enabled).toBe(true);
    // An app administrator cannot delete rules, only open the app to everyone again.
    const manager = server("oidc", { [`GET ${APP}/assignment`]: { mode: "groups" } });
    await createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: false, call: manager.call });
    expect(manager.asked.slice(2)).toEqual([`GET ${APP}/assignment`, `PUT ${APP}/assignment`, `POST ${APP}/enable`]);
    expect(manager.bodies[`PUT ${APP}/assignment`]).toEqual({ mode: "everyone" });
    const kept = server("oidc", { [OLD_RULES]: new ApiError(500, "x", null) });
    await failed(createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: true, call: kept.call }));
    expect(kept.asked).not.toContain(`POST ${APP}/enable`);
    expect(kept.asked.at(-1)).toBe(`DELETE ${APP}`);
  });

  test("a lost answer deletes only an app that is ours", async () => {
    const lost = { "POST /api/admin/applications": new NetworkError("x") };
    const ours = server("oidc", { ...lost, [`GET ${APP}`]: { application: { binding: "c1" } } });
    await failed(createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: true, call: ours.call }));
    expect(ours.asked.at(-1)).toBe(`DELETE ${APP}`);
    const theirs = server("oidc", { ...lost, [`GET ${APP}`]: { application: { binding: "c9" } } });
    await failed(createApplication("oidc", "web", filled("oidc", "web"), { mayClearRules: true, call: theirs.call }));
    expect(theirs.asked).not.toContain(`DELETE ${APP}`);
    expect(theirs.asked.at(-1)).toBe("DELETE /api/admin/oidc-clients/c1");
  });

  test("a logo that fails is only reported", async () => {
    const icon = new File(["x"], "a.png", { type: "image/png" });
    const app = await createApplication("bookmark", "web", filled("bookmark", "web", { icon }), { mayClearRules: true, call: server("bookmark").call, putIcon: () => Promise.reject(new Error("x")) });
    expect(app).toMatchObject({ enabled: true, iconFailed: true });
  });
});

describe("what the form asks to fix", () => {
  test("a filled form has nothing, an empty one starts at its first field", () => {
    for (const method of ["oidc", "saml", "wsfed", "swa", "bookmark", "api"] as const) {
      const type = method === "api" ? "service" : "web";
      expect(applicationProblems(method, type, filled(method, type))).toEqual([]);
      const problems = applicationProblems(method, type, emptyApplication(type)).map(({ field }) => field);
      expect(problems.slice(0, 2)).toEqual(method === "bookmark" ? ["launchUrl", "name"] : ["name", "slug"]);
      expect(problems.length).toBeGreaterThan(2);
    }
  });

  test("groups need a choice and an identifier that can hold rules", () => {
    const saml = filled("saml", "web", { choice: "groups" });
    expect(applicationProblems("saml", "web", saml)).toMatchObject([{ field: "groups" }]);
    const odd = { ...saml, groups: ["g1"], saml: { ...saml.saml, entityId: "https://sp.example.com?a=1" } };
    expect(applicationProblems("saml", "web", odd)).toMatchObject([{ field: "groups" }]);
    expect(canHoldRules(gateSubject("bookmark", null))).toBe(true);
  });

  test("the common fields follow the server", () => {
    expect([nameProblem(" "), slugProblem("Wiki"), slugProblem("new"), slugProblem("")].every(Boolean)).toBe(true);
    expect([nameProblem("위키"), slugProblem("team-wiki"), launchUrlProblem(""), launchUrlProblem("https://a.example.com/x?y=1")]).toEqual([null, null, null, null]);
    for (const url of ["http://a.example.com", "a.example.com", "https://u:p@a.example.com", "https://a.example.com/#x"]) expect(launchUrlProblem(url)).toBeTruthy();
    expect(detailProblems({ description: "x".repeat(513), categoryGroup: "x".repeat(65) }).map(({ field }) => field)).toEqual(["description", "categoryGroup"]);
  });

  test("a SAML registration names the field that is wrong", () => {
    const { saml } = filled("saml", "web");
    const fields = (next: Partial<typeof saml>) => samlProblems({ ...saml, ...next }).map(({ field }) => field);
    expect(fields({})).toEqual([]);
    expect(samlProblems(samlDraftFromProvider()).map(({ field }) => field)).toEqual(["entityId", "acsUrl", "signingCertificate"]);
    expect(fields({ acsUrl: "http://a.example.com" })).toEqual(["acsUrl"]);
    expect(fields({ extraAcsUrls: "nope", sloUrl: "http://a.example.com" })).toEqual(["extraAcsUrls", "sloUrl"]);
    expect(fields({ extraAcsUrls: Array.from({ length: 10 }, (_, i) => `https://a.example.com/${i}`).join("\n") })).toEqual(["extraAcsUrls"]);
    expect(fields({ wantAuthnRequestsSigned: false, certificate: "" })).toEqual([]);
    expect(fields({ certificate: "x", encryptAssertions: true })).toEqual(["signingCertificate", "encryptionCertificate"]);
  });
});

describe("the settings of an OAuth client", () => {
  test("what the form sends is what the server takes, for every kind of app", () => {
    for (const type of ["web", "spa", "native", "service"] as const) {
      const draft = { ...defaultOidcDraft(type), redirectUris: ["https://app.example.com/callback", ""], ...(type === "service" ? { scopes: ["orders:read"] } : {}) };
      expect(oidcProblems(type, draft)).toEqual([]);
      expect(() => validateClientInput({ name: "Wiki", applicationType: type, ...oidcBody(type, draft) } as never)).not.toThrow();
    }
  });

  test("addresses are refused by kind of app", () => {
    expect(clientUriProblem("http://localhost:3000/cb", "web")).toBeNull();
    expect(clientUriProblem("myapp://callback", "native")).toBeNull();
    for (const [url, type] of [["myapp://callback", "web"], ["http://app.example.com", "native"], ["javascript:alert(1)", "native"], ["https://*.example.com", "web"], ["https://a.example.com/#x", "spa"]] as const) {
      expect(clientUriProblem(url, type)).toBeTruthy();
    }
  });

  test("only ways to sign in that the server has are offered, and what is set stays", () => {
    expect(grantOptions("web", {}, ["authorization_code"])).toEqual({ options: ["authorization_code", "refresh_token"], locked: ["authorization_code"] });
    const all = { device_authorization_endpoint: "x", backchannel_authentication_endpoint: "x" };
    expect(grantOptions("web", all, []).options).toEqual(["authorization_code", "refresh_token", "device_code", "ciba"]);
    expect(grantOptions("spa", all, []).options).not.toContain("ciba");
    expect(grantOptions("web", {}, ["authorization_code", "ciba"]).options).toContain("ciba");
  });

  test("changing the kind of app keeps what was typed", () => {
    const draft = { ...defaultOidcDraft("web"), grants: ["ciba" as const], redirectUris: ["https://a.example.com"] };
    expect(retypeOidcDraft(draft, "spa")).toMatchObject({ grants: ["authorization_code"], redirectUris: ["https://a.example.com"] });
  });

  test("next steps exist only where the server supports them", () => {
    expect(appCapabilities("oidc", "service")).toEqual({ assignment: false, entitlements: false, provisioning: false, logout: false });
    expect(appCapabilities("swa")).toMatchObject({ entitlements: false, logout: false, provisioning: true });
    expect(appCapabilities("wsfed")).toMatchObject({ entitlements: true, logout: false });
  });
});
